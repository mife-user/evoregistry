package app

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/authz"
	"github.com/evoregistry/evoregistry/internal/config"
	"github.com/evoregistry/evoregistry/internal/darwin"
	"github.com/evoregistry/evoregistry/internal/egress"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/gateway"
	"github.com/evoregistry/evoregistry/internal/hash"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/mcp"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/observability"
	"github.com/evoregistry/evoregistry/internal/policy"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/sandbox"
	"github.com/evoregistry/evoregistry/internal/schema"
	"github.com/evoregistry/evoregistry/internal/store"
	"github.com/evoregistry/evoregistry/internal/telemetry"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
	"github.com/evoregistry/evoregistry/web/console"
)

var (
	// Version 可在 Release 构建时通过 -ldflags "-X github.com/evoregistry/evoregistry/internal/app.Version=..." 注入。
	Version = "1.0.1"
)

const defaultSkillMaxConcurrency = 16

// Application 聚合四平面六组件，支撑 --dev 单进程 All-in-One 模式与全链路端到端验证。
type Application struct {
	Config      config.Config
	Store          store.Store
	Bus            events.EventBus
	Ledger         *ledger.Service
	OutboxRelay    *ledger.OutboxRelay
	Router         *alias.Router
	Runner         *runtime.LocalRunner
	Subprocess     *runtime.SubprocessExecutor
	Container      *runtime.ContainerExecutor
	MicroVM        *runtime.MicroVMExecutor
	Executor       runtime.ToolExecutor
	SkillEngine    *runtime.SkillOrchestrator
	VCR         *egress.VCRStore
	EgressProxy *egress.TransparentProxy
	Gateway     *gateway.SecurityGateway
	Sandbox     *sandbox.Runner
	Telemetry      *telemetry.Collector
	Provider       *darwin.DeterministicRepairProvider
	ActiveProvider darwin.LLMProvider
	Darwin         *darwin.Worker
	pgLockerClose  func() error
	Policy         *policy.Engine
	Authz          *authz.Authorizer
	Audit          *authz.AuditLog
	Metrics        *observability.MetricsRegistry
	Tracer         *observability.Tracer
	OTelExporter   *observability.OTLPExporter
	MCP            *mcp.Server
	mirrorMu       *sync.RWMutex
	mirrorClosed   *bool
	mirrorWG       *sync.WaitGroup
	approvalMu     sync.Mutex
	readOnlyMode   atomic.Bool
	baseCancel     context.CancelFunc
}

// ReadOnlyMode 返回全局只读维护模式是否开启。
func (a *Application) ReadOnlyMode() bool {
	return a.readOnlyMode.Load()
}

// SetReadOnlyMode 切换全局只读维护模式。
func (a *Application) SetReadOnlyMode(enabled bool) {
	a.readOnlyMode.Store(enabled)
}

func (a *Application) rejectIfReadOnly(w http.ResponseWriter) bool {
	if a.ReadOnlyMode() {
		writeJSON(w, http.StatusLocked, map[string]any{
			"error": "read_only_mode is enabled; disable it via /v1/runtime/modes before mutating state",
		})
		return true
	}
	return false
}

func (a *Application) runtimeModesSnapshot() map[string]any {
	egressAddr := ""
	egressStatus := "disabled"
	if a.EgressProxy != nil {
		egressAddr = a.EgressProxy.Addr()
		egressStatus = "ready (" + egressAddr + ")"
	}
	outboxRunning := a.OutboxRelay != nil && a.OutboxRelay.Running()
	outboxStatus := "stopped"
	if outboxRunning {
		outboxStatus = "ready"
	}
	autoHeal := true
	if a.Darwin != nil {
		autoHeal = a.Darwin.AutoHealEnabled()
	}
	piiRedaction := true
	if a.Telemetry != nil {
		piiRedaction = a.Telemetry.PIIRedactionEnabled()
	}
	policyLive := false
	if a.Policy != nil {
		policyLive = a.Policy.LiveDeliveryEnabled()
	}
	demoV2 := false
	if a.Runner != nil {
		demoV2 = a.Runner.UpstreamSchemaV2Mode()
	}
	demoUnsafe := false
	if a.Provider != nil {
		demoUnsafe = a.Provider.ForceUnsafe()
	}
	var budget any
	if a.Darwin != nil {
		budget = a.Darwin.BudgetSnapshot()
	}
	allowedFSRoots := a.Config.AllowedFSRoots
	if allowedFSRoots == nil {
		allowedFSRoots = []string{}
	}
	return map[string]any{
		"modes": map[string]bool{
			"auto_heal":            autoHeal,
			"pii_redaction":        piiRedaction,
			"read_only_mode":       a.ReadOnlyMode(),
			"outbox_relay":         outboxRunning,
			"egress_proxy":         a.EgressProxy != nil,
			"policy_live_delivery": policyLive,
			"demo_upstream_v2":     demoV2,
			"demo_force_unsafe":    demoUnsafe,
		},
		"capabilities": map[string]bool{
			"egress_proxy_toggleable": false,
			"demo_runner_available":   a.Runner != nil,
			"demo_provider_available": a.Provider != nil,
		},
		"engine": map[string]any{
			"mode":               a.Config.Mode,
			"version":            Version,
			"storage_driver":     a.Config.StorageDriver,
			"event_bus_driver":   a.Config.EventBusDriver,
			"executor_mode":      a.Config.ExecutorMode,
			"llm_provider":       a.Config.LLMProvider,
			"darwin_lock_driver": a.Config.DarwinLockDriver,
			"egress_proxy_addr":  egressAddr,
			"allowed_fs_roots":   allowedFSRoots,
		},
		"budget": budget,
		"components": map[string]string{
			"ledger_core":      "ready",
			"outbox_relay":     outboxStatus,
			"alias_router":     "ready",
			"mcp_gateway":      "ready",
			"egress_proxy":     egressStatus,
			"security_gateway": "ready",
			"sandbox_runner":   "ready",
			"skill_engine":     "ready",
			"telemetry":        "ready",
			"darwin_worker":    "ready",
		},
	}
}

type proxyEgressHook struct {
	proxy *egress.TransparentProxy
}

func (h *proxyEgressHook) Prepare(artifact v1.ToolArtifact, replayVCR bool) (*runtime.EgressSession, error) {
	sessID, proxyURL, err := h.proxy.StartSession(artifact, replayVCR)
	if err != nil {
		return nil, err
	}
	return &runtime.EgressSession{
		ProxyURL: proxyURL,
		Finish: func() runtime.EgressSummary {
			sum := h.proxy.EndSession(sessID)
			return runtime.EgressSummary{
				LastExchange: sum.LastExchange,
				BlockedError: sum.BlockedError,
			}
		},
	}, nil
}

// NewAllInOne 组装完整的本地多组件闭环实例，并预置一条示例财务查询工具基线。
func NewAllInOne(cfg config.Config) (*Application, error) {
	return NewAllInOneWithDeps(cfg, nil, nil)
}

// NewAllInOneWithDeps 允许调用方或测试注入共享 Store 与 EventBus（用于多副本 HA 控制面联调）。
func NewAllInOneWithDeps(cfg config.Config, customStore store.Store, customBus events.EventBus) (*Application, error) {
	storageDrv := strings.ToLower(strings.TrimSpace(cfg.StorageDriver))
	if storageDrv == "" {
		storageDrv = "memory_wal"
	}
	cfg.StorageDriver = storageDrv

	st := customStore
	var err error
	if st == nil {
		switch storageDrv {
		case "memory_wal":
			st, err = store.NewMemoryWALStore(cfg.WALPath)
		case "embedded":
			dataDir := strings.TrimSpace(cfg.DataDir)
			if dataDir == "" {
				dataDir = "./data/embedded"
			}
			st, err = store.NewEmbeddedStore(store.EmbeddedConfig{
				DataDir:        dataDir,
				AutoCompactOps: cfg.EmbeddedAutoCompactOps,
				DisableFsync:   cfg.EmbeddedDisableFsync,
			})
		case "postgres", "postgresql":
			if strings.TrimSpace(cfg.StorageDSN) == "" {
				return nil, fmt.Errorf("storage_driver=postgres requires storage_dsn")
			}
			st, err = store.OpenPostgres(context.Background(), cfg.StorageDSN)
		default:
			return nil, fmt.Errorf("unsupported storage_driver %q (expected memory_wal, embedded, or postgres)", cfg.StorageDriver)
		}
		if err != nil {
			return nil, err
		}
	}

	bus := customBus
	if bus == nil {
		ebDrv := strings.ToLower(strings.TrimSpace(cfg.EventBusDriver))
		if ebDrv == "" {
			ebDrv = "memory"
		}
		cfg.EventBusDriver = ebDrv
		switch ebDrv {
		case "memory":
			bus = events.NewMemoryBus(200)
		case "nats", "nats_jetstream":
			bus, err = events.NewNATSBus(events.NATSConfig{
				URL:           cfg.EventBusURL,
				Stream:        cfg.EventBusStream,
				SubjectPrefix: cfg.EventBusSubjectPrefix,
				QueueGroup:    cfg.EventBusQueueGroup,
				UseJetStream:  ebDrv == "nats_jetstream",
				EnsureStream:  ebDrv == "nats_jetstream",
			})
		case "webhook":
			eps := make([]events.WebhookEndpoint, 0, len(cfg.EventBusWebhookURLs))
			for _, u := range cfg.EventBusWebhookURLs {
				eps = append(eps, events.WebhookEndpoint{
					URL:    u,
					Secret: cfg.EventBusWebhookSecret,
				})
			}
			isDev := strings.EqualFold(strings.TrimSpace(cfg.Mode), "dev")
			bus, err = events.NewWebhookBus(events.WebhookConfig{
				NodeID:         cfg.NodeID,
				Endpoints:      eps,
				SigningSecret:  cfg.EventBusWebhookSecret,
				RequireSecret:  !isDev,
				BlockLinkLocal: !isDev,
			})
		default:
			err = fmt.Errorf("unsupported event_bus driver %q", cfg.EventBusDriver)
		}
		if err != nil {
			if closer, ok := st.(io.Closer); ok && customStore == nil {
				_ = closer.Close()
			}
			return nil, err
		}
	}
	var egressProxy *egress.TransparentProxy
	var pgLockerClose func() error
	cleanupDeps := func() {
		if pgLockerClose != nil {
			_ = pgLockerClose()
		}
		if egressProxy != nil {
			_ = egressProxy.Close(context.Background())
		}
		if customBus == nil {
			if closer, ok := bus.(io.Closer); ok {
				_ = closer.Close()
			}
		}
		if customStore == nil {
			if closer, ok := st.(io.Closer); ok {
				_ = closer.Close()
			}
		}
	}

	led := ledger.NewServiceWithConfig(st, bus, cfg.Outbox)
	rt := alias.NewRouter(st, bus)
	mockRunner := runtime.NewLocalRunner()

	execMode := strings.TrimSpace(cfg.ExecutorMode)
	if execMode == "" {
		execMode = "mock"
	}
	cfg.ExecutorMode = execMode

	vcr := egress.NewPersistentVCRStore(st)
	var egressHook runtime.EgressHook
	if cfg.EnableEgressProxy || execMode == "subprocess" || execMode == "container" || execMode == "microvm" || execMode == "firecracker" || execMode == "wasmtime" {
		egressAddr := strings.TrimSpace(cfg.EgressProxyAddr)
		if egressAddr == "" {
			egressAddr = "127.0.0.1:0"
		}
		isDevEgress := strings.EqualFold(strings.TrimSpace(cfg.Mode), "dev")
		egressProxy = egress.NewTransparentProxy(vcr,
			egress.WithAllowPrivateIPs(isDevEgress),
			egress.WithBlockLinkLocal(true),
		)
		if err := egressProxy.Start(egressAddr); err != nil {
			cleanupDeps()
			return nil, fmt.Errorf("start egress proxy on %s: %w", egressAddr, err)
		}
		egressHook = &proxyEgressHook{proxy: egressProxy}
	}

	subExec := runtime.NewSubprocessExecutor(runtime.SubprocessConfig{
		Egress:         egressHook,
		AllowedFSRoots: cfg.AllowedFSRoots,
	})
	ctrExec := runtime.NewContainerExecutor(runtime.ContainerConfig{
		Engine:                 cfg.ContainerEngine,
		NetworkName:            cfg.ContainerNetwork,
		RequireIsolatedNetwork: !strings.EqualFold(strings.TrimSpace(cfg.Mode), "dev"),
		ProxyHost:              cfg.ContainerProxyHost,
		AllowedFSRoots:         cfg.AllowedFSRoots,
		Egress:                 egressHook,
	})
	microVMExec := runtime.NewMicroVMExecutor(runtime.MicroVMConfig{
		Backend:          cfg.MicroVMBackend,
		RequireTapNetwork: !strings.EqualFold(strings.TrimSpace(cfg.Mode), "dev"),
		KernelImagePath:  cfg.FirecrackerKernel,
		RootfsPath:       cfg.FirecrackerRootfs,
		SnapshotPath:     cfg.FirecrackerSnapshot,
		MemFilePath:      cfg.FirecrackerMemFile,
		TapDevice:        cfg.FirecrackerTap,
		ProxyHost:        cfg.MicroVMProxyHost,
		WasmtimeBinary:   cfg.WasmtimeBinary,
		WasmPythonModule: cfg.WasmPythonModule,
		WasmNodeModule:   cfg.WasmNodeModule,
		Egress:           egressHook,
	})

	var prodExec runtime.ToolExecutor = mockRunner
	var sbDriver sandbox.SandboxDriver = sandbox.NewLocalDriverWithName(mockRunner, "tier0-local-mock")
	switch execMode {
	case "mock":
	case "subprocess":
		prodExec = subExec
		sbDriver = sandbox.NewLocalDriverWithName(subExec.WithReplayVCR(true), "tier0-local-subprocess")
	case "container":
		eng := strings.ToLower(strings.TrimSpace(cfg.ContainerEngine))
		switch eng {
		case "", "auto", "docker", "podman":
		default:
			cleanupDeps()
			return nil, fmt.Errorf("unsupported container_engine %q (expected auto, docker, or podman)", cfg.ContainerEngine)
		}
		prodExec = ctrExec
		sbDriver = sandbox.NewContainerDriver(ctrExec)
	case "microvm", "firecracker", "wasmtime":
		backend := strings.ToLower(strings.TrimSpace(cfg.MicroVMBackend))
		if execMode == "firecracker" || execMode == "wasmtime" {
			backend = execMode
		}
		switch backend {
		case "", "auto", "firecracker", "wasmtime":
		default:
			cleanupDeps()
			return nil, fmt.Errorf("unsupported microvm_backend %q (expected auto, firecracker, or wasmtime)", cfg.MicroVMBackend)
		}
		if backend != "" && backend != microVMExec.BackendName() && (execMode == "firecracker" || execMode == "wasmtime") {
			microVMExec = runtime.NewMicroVMExecutor(runtime.MicroVMConfig{
				Backend:          backend,
				KernelImagePath:  cfg.FirecrackerKernel,
				RootfsPath:       cfg.FirecrackerRootfs,
				SnapshotPath:     cfg.FirecrackerSnapshot,
				MemFilePath:      cfg.FirecrackerMemFile,
				TapDevice:        cfg.FirecrackerTap,
				ProxyHost:        cfg.MicroVMProxyHost,
				WasmtimeBinary:   cfg.WasmtimeBinary,
				WasmPythonModule: cfg.WasmPythonModule,
				WasmNodeModule:   cfg.WasmNodeModule,
				Egress:           egressHook,
			})
		}
		prodExec = microVMExec
		sbDriver = sandbox.NewMicroVMDriver(microVMExec)
	default:
		cleanupDeps()
		return nil, fmt.Errorf("unsupported executor_mode %q (expected mock, subprocess, container, microvm, firecracker, or wasmtime)", cfg.ExecutorMode)
	}

	gw := gateway.NewSecurityGateway(st, led)
	gw.SetRequirePythonAST(!strings.EqualFold(strings.TrimSpace(cfg.Mode), "dev"))
	gw.SetAllowedFSRoots(cfg.AllowedFSRoots)
	sb := sandbox.NewRunner(sbDriver, st, led, rt)
	tel := telemetry.NewCollector(cfg.Telemetry, st, led, rt, bus)

	llmName := strings.TrimSpace(cfg.LLMProvider)
	if llmName == "" {
		llmName = "deterministic_local"
	}
	cfg.LLMProvider = llmName

	activeProvider, err := darwin.NewLLMProvider(darwin.HTTPProviderConfig{
		Provider: llmName,
		Model:    cfg.LLMModel,
		BaseURL:  cfg.LLMBaseURL,
	})
	if err != nil {
		cleanupDeps()
		return nil, err
	}
	prov, _ := activeProvider.(*darwin.DeterministicRepairProvider)
	dw := darwin.NewWorker(activeProvider, st, led, rt, bus)
	dw.SetBudgetGuard(darwin.NewBudgetGuard(cfg.DarwinBudget))
	switch strings.ToLower(strings.TrimSpace(cfg.DarwinLockDriver)) {
	case "", "memory":
	case "postgres":
		sqlSt, ok := st.(*store.SQLStore)
		if !ok || sqlSt.DB() == nil {
			cleanupDeps()
			return nil, fmt.Errorf("darwin lock_driver=postgres requires postgres storage driver")
		}
		var pgLocker *darwin.PostgresAdvisoryLocker
		var lErr error
		if strings.TrimSpace(cfg.StorageDSN) != "" {
			pgLocker, lErr = darwin.NewPostgresAdvisoryLockerFromDSN(context.Background(), cfg.StorageDSN)
		} else {
			pgLocker, lErr = darwin.NewPostgresAdvisoryLocker(sqlSt.DB())
		}
		if lErr != nil {
			cleanupDeps()
			return nil, lErr
		}
		pgLockerClose = pgLocker.Close
		dw.SetLocker(pgLocker)
	case "redis":
		nodes := make([]darwin.RedisNodeConfig, 0, len(cfg.DarwinRedisAddrs))
		for _, addr := range cfg.DarwinRedisAddrs {
			nodes = append(nodes, darwin.RedisNodeConfig{
				Addr:     addr,
				Password: cfg.DarwinRedisPassword,
			})
		}
		redlock, lErr := darwin.NewRedisRedlock(nodes)
		if lErr != nil {
			cleanupDeps()
			return nil, lErr
		}
		dw.SetLocker(redlock)
	default:
		cleanupDeps()
		return nil, fmt.Errorf("unsupported darwin lock_driver %q (expected memory, postgres, or redis)", cfg.DarwinLockDriver)
	}
	policyRules := cfg.PolicyRules
	if len(policyRules) == 0 {
		policyRules = []policy.Rule{
			{
				NamespacePattern: "*",
				TriggerEvent:     cloudevents.EventEvolutionQuarantined,
				Plugin:           "oncall_alert_webhook",
				WebhookURL:       "https://alerts.internal.example/evoregistry/quarantine",
				TimeoutMS:        3000,
			},
		}
	}
	pol := policy.NewEngine(policyRules)
	policySecret := strings.TrimSpace(cfg.PolicyWebhookSecret)
	pol.SetDeliveryConfig(policy.DeliveryConfig{
		LiveDelivery:    cfg.PolicyLiveDelivery,
		SigningSecret:   policySecret,
		CallbackBaseURL: cfg.PolicyCallbackBaseURL,
		AllowPrivateIPs: cfg.PolicyAllowPrivateIPs,
	})
	// 将已验签的 BYO 异步回调作为标准 CloudEvent 发布至事件总线，供外部订阅与后续 RBAC 审批流（P4-03）消费。
	pol.SetCallbackHandler(func(ctx context.Context, cb policy.CallbackRequest, rec policy.CallbackRecord) error {
		evt := cloudevents.NewEvent(
			"io.evoregistry.policy.callback.v1",
			"evoregistry://policy/callback",
			rec.Subject,
			map[string]any{
				"delivery_id":  cb.DeliveryID,
				"event_id":     rec.EventID,
				"content_hash": cb.ContentHash,
				"plugin":       rec.Plugin,
				"action":       cb.Action,
				"verdict":      cb.Verdict,
				"summary":      cb.Summary,
				"details":      cb.Details,
			},
		)
		return bus.Publish(ctx, evt)
	})
	mcpSrv := mcp.NewServer(st, rt, prodExec, tel)
	appCtx, appCancel := context.WithCancel(context.Background())
	mirrorMu := &sync.RWMutex{}
	mirrorClosed := false
	mirrorWG := &sync.WaitGroup{}
	mirrorSem := make(chan struct{}, defaultSkillMaxConcurrency)
	skillSchemaCache := schema.NewCache(1024)
	skillEngine := runtime.NewSkillOrchestrator(runtime.AliasCallFunc(func(callCtx context.Context, aliasURI string, args map[string]any) runtime.ExecutionResult {
		dec, err := rt.Resolve(aliasURI)
		if err != nil {
			return runtime.ExecutionResult{
				Success:      false,
				ErrorType:    "AliasResolveError",
				ErrorMessage: err.Error(),
				DurationMS:   1,
			}
		}
		rec, ok := st.GetArtifact(dec.TargetHash)
		if !ok {
			return runtime.ExecutionResult{
				Success:      false,
				ErrorType:    "ArtifactNotFound",
				ErrorMessage: fmt.Sprintf("resolved hash %s not found in ledger", dec.TargetHash),
				DurationMS:   1,
			}
		}
		if len(rec.Artifact.Contract.InputSchema) > 0 {
			validateArgs := args
			if validateArgs == nil {
				validateArgs = map[string]any{}
			}
			cacheKey := rec.Artifact.ContentHash + ":input:" + rec.Artifact.Contract.SchemaFingerprint
			vErrs, cErr := skillSchemaCache.Validate(cacheKey, rec.Artifact.Contract.InputSchema, validateArgs)
			if cErr != nil || len(vErrs) > 0 {
				msg := ""
				if cErr != nil {
					msg = fmt.Sprintf("input schema compile error: %v", cErr)
				} else {
					msg = schema.FormatErrors(vErrs)
				}
				return runtime.ExecutionResult{
					Success:      false,
					ErrorType:    "InputSchemaViolation",
					ErrorMessage: msg,
					DurationMS:   1,
				}
			}
		}
		res := prodExec.Execute(callCtx, rec.Artifact, args)
		// 编排级取消（如兄弟节点 fail_fast 或调用方撤回）不得污染目标健康工具的 SLA 统计或触发伪自愈
		isOrchCancel := callCtx.Err() != nil && res.ErrorType == "ContextCanceled"
		if tel != nil && !isOrchCancel {
			telCtx := context.WithoutCancel(callCtx)
			tel.RecordExecution(telCtx, dec.AliasURI, rec.Artifact.Name, rec.Artifact.ContentHash, dec.IsCandidate, args, res)
		}
		if dec.MirrorHash != "" && rec.Artifact.SideEffectLevel == v1.SideEffectReadOnly && callCtx.Err() == nil {
			if mirrorRec, ok := st.GetArtifact(dec.MirrorHash); ok && mirrorRec.Artifact.SideEffectLevel == v1.SideEffectReadOnly {
				mirrorMu.RLock()
				closed := mirrorClosed
				if !closed {
					mirrorWG.Add(1)
				}
				mirrorMu.RUnlock()
				if !closed {
					go func(art v1.ToolArtifact) {
						defer mirrorWG.Done()
						select {
						case mirrorSem <- struct{}{}:
							defer func() { <-mirrorSem }()
						case <-appCtx.Done():
							return
						}
						mCtx, cancel := context.WithTimeout(appCtx, 15*time.Second)
						defer cancel()
						mRes := prodExec.Execute(mCtx, art, args)
						if tel != nil && appCtx.Err() == nil {
							tel.RecordExecution(mCtx, dec.AliasURI, art.Name, art.ContentHash, true, args, mRes)
						}
					}(mirrorRec.Artifact)
				}
			}
		}
		return res
	}), defaultSkillMaxConcurrency)

	// 挂载事件闭环订阅关系
	rt.RegisterSubscriptions(bus)
	gw.RegisterSubscriptions(bus)
	sb.RegisterSubscriptions(bus)
	dw.RegisterSubscriptions(bus)
	pol.RegisterSubscriptions(bus)
	mcpSrv.RegisterSubscriptions(bus)

	authzEngine, err := authz.NewAuthorizer(cfg.Mode, cfg.AdminToken, cfg.RBACPrincipals)
	if err != nil {
		appCancel()
		cleanupDeps()
		return nil, fmt.Errorf("init RBAC authorizer: %w", err)
	}
	if err := authzEngine.ValidateStartup(); err != nil {
		appCancel()
		cleanupDeps()
		return nil, err
	}
	mcpSrv.SetNamespaceFilter(func(ctx context.Context, toolName string) bool {
		if !authzEngine.Enabled() {
			return true
		}
		p, ok := authz.PrincipalFromContext(ctx)
		if !ok {
			return false
		}
		return authz.HasNamespaceAccess(p, authz.ExtractNamespace(toolName))
	})
	auditLog, err := authz.NewAuditLog(cfg.AuditLogPath, 10000)
	if err != nil {
		appCancel()
		cleanupDeps()
		return nil, fmt.Errorf("init audit log: %w", err)
	}

	metricsReg := observability.NewMetricsRegistry()
	tracer := observability.NewTracer()
	flushInterval := time.Duration(cfg.OTelFlushIntervalSec) * time.Second
	if flushInterval <= 0 {
		flushInterval = 15 * time.Second
	}
	otelExp := observability.NewOTLPExporter(observability.OTLPExporterConfig{
		ServiceName:     cfg.OTelServiceName,
		ServiceVersion:  Version,
		TracesEndpoint:  cfg.OTelTracesEndpoint,
		MetricsEndpoint: cfg.OTelMetricsEndpoint,
		FlushInterval:   flushInterval,
	}, metricsReg, tracer)

	relay := ledger.NewOutboxRelay(st, bus, cfg.Outbox)

	app := &Application{
		Config:         cfg,
		Store:          st,
		Bus:            bus,
		Ledger:         led,
		OutboxRelay:    relay,
		Router:         rt,
		Runner:         mockRunner,
		Subprocess:     subExec,
		Container:      ctrExec,
		MicroVM:        microVMExec,
		Executor:       prodExec,
		SkillEngine:    skillEngine,
		VCR:            vcr,
		EgressProxy:    egressProxy,
		Gateway:        gw,
		Sandbox:        sb,
		Telemetry:      tel,
		Provider:       prov,
		ActiveProvider: activeProvider,
		Darwin:         dw,
		pgLockerClose:  pgLockerClose,
		Policy:         pol,
		Authz:          authzEngine,
		Audit:          auditLog,
		Metrics:        metricsReg,
		Tracer:         tracer,
		OTelExporter:   otelExp,
		MCP:            mcpSrv,
		mirrorMu:       mirrorMu,
		mirrorClosed:   &mirrorClosed,
		mirrorWG:       mirrorWG,
		baseCancel:     appCancel,
	}

	if err := app.seedDefaultDemoTool(); err != nil {
		_ = app.Close(context.Background())
		return nil, err
	}
	// 所有订阅挂载且种子初始化完毕后再启动 Outbox 补偿，确保崩溃重启遗留的 pending 事件立刻闭环推进。
	relay.Start(context.Background())
	otelExp.Start(appCtx)
	return app, nil
}

// Close 优雅释放后台监听资源（Outbox 补偿协程、MCP SSE 长连接、透明出向代理与在途影子镜像任务）。
func (a *Application) Close(ctx context.Context) error {
	var errs []error
	if a.OutboxRelay != nil {
		if err := a.OutboxRelay.Stop(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if a.OTelExporter != nil {
		if err := a.OTelExporter.Stop(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if a.Audit != nil {
		if err := a.Audit.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if a.Darwin != nil {
		if err := a.Darwin.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if a.pgLockerClose != nil {
		if err := a.pgLockerClose(); err != nil {
			errs = append(errs, err)
		}
	}
	if a.MCP != nil {
		if err := a.MCP.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if a.EgressProxy != nil {
		if err := a.EgressProxy.Close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if a.mirrorMu != nil && a.mirrorClosed != nil {
		a.mirrorMu.Lock()
		*a.mirrorClosed = true
		a.mirrorMu.Unlock()
	}
	if a.baseCancel != nil {
		a.baseCancel()
	}
	if a.mirrorWG != nil {
		waitDone := make(chan struct{})
		go func() {
			a.mirrorWG.Wait()
			close(waitDone)
		}()
		if ctx == nil {
			<-waitDone
		} else {
			select {
			case <-waitDone:
			case <-ctx.Done():
				errs = append(errs, ctx.Err())
			}
		}
	}
	if closer, ok := a.Bus.(io.Closer); ok {
		if err := closer.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if closer, ok := a.Store.(io.Closer); ok {
		if err := closer.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (a *Application) seedDefaultDemoTool() error {
	if len(a.Store.ListArtifacts()) > 0 {
		return nil
	}
	art := v1.ToolArtifact{
		Name:            "tool:search_financial_report",
		Description:     "查询指定上市公司的年度财报营收指标（支持自动故障自愈演示）",
		CreatedBy:       "human:seed",
		ActorRole:       v1.ActorHuman,
		CreatedAt:       time.Now().UTC(),
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage:     "ghcr.io/evoregistry/python-runner:3.11-slim",
			LockfileType:  "Pipfile.lock",
			LockfileHash:  "sha256:4b227777d4dd1fc6",
			TimeoutMS:     5000,
			MemoryLimitMB: 256,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.sec\.gov/v1/.*`},
			ForbiddenSyscalls: []string{"os.system", "subprocess.Popen", "eval", "exec"},
		},
		Contract: v1.ContractSpec{
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"ticker", "year"},
				"properties": map[string]any{
					"ticker": map[string]any{"type": "string"},
					"year":   map[string]any{"type": "integer"},
				},
			},
			OutputSchema: map[string]any{
				"type":     "object",
				"required": []string{"revenue_usd", "source_url"},
			},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: defaultSeedSource(a.Config.ExecutorMode),
		},
	}

	rec, err := a.Ledger.SeedActiveArtifact(art)
	if err != nil {
		if strings.Contains(err.Error(), "already exists") {
			a.Router.SyncFromStore()
			return nil
		}
		return err
	}
	_, err = a.Router.BindDirect("tool:search_financial_report@stable", art.Name, rec.Artifact.ContentHash, art.SideEffectLevel)
	return err
}

// Handler 返回聚合了控制面 REST API、MCP HTTP 网关与内嵌可视化控制台的 HTTP Handler。
func (a *Application) Handler() http.Handler {
	mux := http.NewServeMux()

	if a.Config.EnableConsole {
		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'")
			_, _ = w.Write(console.IndexHTML)
		})
	}

	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		egressStatus := "disabled"
		if a.EgressProxy != nil {
			egressStatus = "ready"
		}
		outboxStatus := "stopped"
		if a.OutboxRelay != nil && a.OutboxRelay.Running() {
			outboxStatus = "ready"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":           "ok",
			"mode":             a.Config.Mode,
			"storage_driver":   a.Config.StorageDriver,
			"event_bus_driver": a.Config.EventBusDriver,
			"executor_mode":    a.Config.ExecutorMode,
			"read_only_mode":   a.ReadOnlyMode(),
			"version":          Version,
			"components": map[string]string{
				"ledger_core":      "ready",
				"outbox_relay":     outboxStatus,
				"alias_router":     "ready",
				"mcp_gateway":      "ready",
				"egress_proxy":     egressStatus,
				"security_gateway": "ready",
				"sandbox_runner":   "ready",
				"skill_engine":     "ready",
				"telemetry":        "ready",
				"darwin_worker":    "ready",
			},
		})
	})

	mux.HandleFunc("GET /v1/tools", func(w http.ResponseWriter, r *http.Request) {
		all := a.Ledger.ListArtifacts()
		filterNS := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("namespace")))
		if a.Authz != nil && a.Authz.Enabled() {
			p, err := a.Authz.Authenticate(r)
			if err != nil {
				status := http.StatusUnauthorized
				if errors.Is(err, authz.ErrInvalidToken) {
					status = http.StatusForbidden
				}
				writeJSON(w, status, map[string]any{"error": err.Error()})
				return
			}
			if !authz.HasPermission(p, authz.PermArtifactRead) {
				a.recordAudit(p, authz.DefaultNamespace, "artifact.list", "tools", "denied", nil)
				writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
				return
			}
			filtered := make([]store.ArtifactRecord, 0, len(all))
			for _, rec := range all {
				ns := authz.ExtractNamespace(rec.Artifact.Name)
				if filterNS != "" && ns != filterNS {
					continue
				}
				if authz.HasNamespaceAccess(p, ns) {
					filtered = append(filtered, rec)
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"artifacts": filtered})
			return
		}
		if filterNS != "" {
			filtered := make([]store.ArtifactRecord, 0, len(all))
			for _, rec := range all {
				if authz.ExtractNamespace(rec.Artifact.Name) == filterNS {
					filtered = append(filtered, rec)
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"artifacts": filtered})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"artifacts": all})
	})

	mux.HandleFunc("GET /v1/runtime/modes", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRBAC(w, r, authz.PermRouteRead, authz.DefaultNamespace, "runtime.modes.read", "runtime_modes"); !ok {
				return
			}
		}
		writeJSON(w, http.StatusOK, a.runtimeModesSnapshot())
	})

	mux.HandleFunc("POST /v1/runtime/modes", func(w http.ResponseWriter, r *http.Request) {
		p, ok := a.authorizeRBAC(w, r, authz.PermRouteManage, authz.DefaultNamespace, "runtime.modes.update", "runtime_modes")
		if !ok {
			return
		}
		var req struct {
			AutoHeal           *bool `json:"auto_heal"`
			PIIRedaction       *bool `json:"pii_redaction"`
			ReadOnlyMode       *bool `json:"read_only_mode"`
			OutboxRelay        *bool `json:"outbox_relay"`
			EgressProxy        *bool `json:"egress_proxy"`
			PolicyLiveDelivery *bool `json:"policy_live_delivery"`
			DemoUpstreamV2     *bool `json:"demo_upstream_v2"`
			DemoForceUnsafe    *bool `json:"demo_force_unsafe"`
		}
		if !decodeStrictJSON(w, r, 64<<10, &req, false) {
			return
		}
		if (req.DemoUpstreamV2 != nil || req.DemoForceUnsafe != nil) && !strings.EqualFold(strings.TrimSpace(a.Config.Mode), "dev") {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "demo runtime toggles are disabled outside dev mode",
			})
			return
		}
		if req.EgressProxy != nil && *req.EgressProxy != (a.EgressProxy != nil) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": "egress_proxy cannot be toggled at runtime; configure enable_egress_proxy / executor_mode at startup",
			})
			return
		}
		changed := map[string]bool{}
		if req.AutoHeal != nil && a.Darwin != nil {
			a.Darwin.SetAutoHealEnabled(*req.AutoHeal)
			changed["auto_heal"] = *req.AutoHeal
		}
		if req.PIIRedaction != nil && a.Telemetry != nil {
			a.Telemetry.SetPIIRedactionEnabled(*req.PIIRedaction)
			changed["pii_redaction"] = *req.PIIRedaction
		}
		if req.ReadOnlyMode != nil {
			a.SetReadOnlyMode(*req.ReadOnlyMode)
			changed["read_only_mode"] = *req.ReadOnlyMode
		}
		if req.OutboxRelay != nil && a.OutboxRelay != nil {
			if *req.OutboxRelay {
				a.OutboxRelay.Start(context.Background())
			} else {
				stopCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				_ = a.OutboxRelay.Stop(stopCtx)
				cancel()
			}
			changed["outbox_relay"] = a.OutboxRelay.Running()
		}
		if req.PolicyLiveDelivery != nil && a.Policy != nil {
			a.Policy.SetLiveDeliveryEnabled(*req.PolicyLiveDelivery)
			changed["policy_live_delivery"] = *req.PolicyLiveDelivery
		}
		if req.DemoUpstreamV2 != nil && a.Runner != nil {
			a.Runner.SetUpstreamSchemaV2Mode(*req.DemoUpstreamV2)
			changed["demo_upstream_v2"] = *req.DemoUpstreamV2
		}
		if req.DemoForceUnsafe != nil && a.Provider != nil {
			a.Provider.SetForceUnsafe(*req.DemoForceUnsafe)
			changed["demo_force_unsafe"] = *req.DemoForceUnsafe
		}
		details := map[string]any{}
		for k, v := range changed {
			details[k] = v
		}
		a.recordAudit(p, authz.DefaultNamespace, "runtime.modes.update", "runtime_modes", "allowed", details)
		writeJSON(w, http.StatusOK, a.runtimeModesSnapshot())
	})

	mux.HandleFunc("POST /v1/tools", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		// 前置鉴权：读 Body 前先验身份与写角色权限（精确命名空间在解码 art.Name 后校验，避免误拦非 default 租户）
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermArtifactWrite); !ok {
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var art v1.ToolArtifact
		if err := json.NewDecoder(r.Body).Decode(&art); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		ns, err := authz.ExtractNamespaceStrict(art.Name)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if hdrNS := strings.TrimSpace(r.Header.Get("X-EvoRegistry-Namespace")); hdrNS != "" {
			normNS, err := authz.NormalizeNamespace(hdrNS)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			if strings.Contains(art.Name, "/") {
				if ns != normNS {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("namespace mismatch: header %q != artifact prefix %q", normNS, ns)})
					return
				}
			} else if strings.TrimSpace(art.Name) != "" {
				art.Name = normNS + "/" + art.Name
				ns = normNS
			}
		}
		p, ok := a.authorizeRBAC(w, r, authz.PermArtifactWrite, ns, "artifact.submit", art.Name)
		if !ok {
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			art.CreatedBy = p.ID
		}
		switch art.ActorRole {
		case "", v1.ActorHuman, v1.ActorDarwin:
		case v1.ActorSystem:
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "actor_role=system cannot be submitted over public HTTP API"})
			return
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("unsupported actor_role %q", art.ActorRole)})
			return
		}
		art.ParentHash = strings.TrimSpace(art.ParentHash)
		secManifestChanged := false
		var comparedParentHash string
		if art.ParentHash != "" {
			parentRec, found := a.Store.GetArtifact(art.ParentHash)
			if !found {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("parent_hash %q not found", art.ParentHash)})
				return
			}
			parentNS := authz.ExtractNamespace(parentRec.Artifact.Name)
			if a.Authz != nil && a.Authz.Enabled() && parentNS != ns {
				a.recordAudit(p, ns, "artifact.submit", art.ParentHash, "denied", map[string]any{"reason": "cross-namespace parent_hash reference"})
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "cross-namespace parent_hash reference is forbidden"})
				return
			}
			if parentRec.Artifact.Name != art.Name {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("parent_hash %q belongs to tool %q, expected %q", art.ParentHash, parentRec.Artifact.Name, art.Name)})
				return
			}
			comparedParentHash = parentRec.Artifact.ContentHash
			secManifestChanged = authz.HasSecurityManifestChange(parentRec.Artifact.SecurityManifest, art.SecurityManifest)
		} else {
			// 防绕过：省略 parent_hash 时自动对比当前路由主版本，或同名最新 active/deprecated/quarantined 制品的 SecurityManifest
			var baseRec *store.ArtifactRecord
			if rt, found := a.Router.FindAliasByTool(art.Name); found && rt.PrimaryHash != "" {
				if parentRec, exists := a.Store.GetArtifact(rt.PrimaryHash); exists {
					cp := parentRec
					baseRec = &cp
				}
			}
			if baseRec == nil {
				for _, cand := range a.Store.ListArtifacts() {
					if cand.Artifact.Name == art.Name && (cand.State == model.ArtifactActive || cand.State == model.ArtifactDeprecated || cand.State == model.ArtifactQuarantined || cand.State == model.ArtifactTesting) {
						if baseRec == nil || cand.Artifact.CreatedAt.After(baseRec.Artifact.CreatedAt) {
							cp := cand
							baseRec = &cp
						}
					}
				}
			}
			if baseRec != nil {
				comparedParentHash = baseRec.Artifact.ContentHash
				secManifestChanged = authz.HasSecurityManifestChange(baseRec.Artifact.SecurityManifest, art.SecurityManifest)
			} else if len(art.SecurityManifest.FSAllowlist) > 0 && !strings.EqualFold(strings.TrimSpace(a.Config.Mode), "dev") {
				comparedParentHash = "<none>"
				secManifestChanged = true
			}
		}
		// D5 时序护栏：仅在目标制品与工单均不存在、且 content_hash 校验一致时提前建单；失败仅回滚本次新建工单
		var preCreatedApprovalID string
		var preCreatedNew bool
		var preTargetHash string
		if secManifestChanged {
			se := art.SideEffectLevel
			if se == "" {
				se = v1.SideEffectReadOnly
			}
			cCopy := art.Contract
			if sig, sErr := hash.ComputeSchemaFingerprint(cCopy.InputSchema, cCopy.OutputSchema); sErr == nil {
				cCopy.SchemaFingerprint = sig
				if computed, hErr := hash.ComputeToolHash(se, art.RuntimeFingerprint, art.SecurityManifest, cCopy, art.Payload); hErr == nil {
					if art.ContentHash != "" && art.ContentHash != computed {
						writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("content_hash mismatch: provided %s != computed %s", art.ContentHash, computed)})
						return
					}
					a.approvalMu.Lock()
					_, artExists := a.Store.GetArtifact(computed)
					preTargetHash = computed
					apID := "apr-sec-" + strings.TrimPrefix(computed, "sha256:")
					if len(apID) > 24 {
						apID = apID[:24]
					}
					_, apExists := a.Store.GetApproval(apID)
					if !artExists && !apExists {
						var aliasURI string
						if rt, found := a.Router.FindAliasByTool(art.Name); found {
							aliasURI = rt.AliasURI
						}
						if err := a.Store.PutApproval(v1.ApprovalRequest{
							ID:          apID,
							ToolName:    art.Name,
							AliasURI:    aliasURI,
							TargetHash:  computed,
							Action:      "approve_security_manifest",
							Status:      "pending",
							RequestedBy: p.ID,
							Reason:      fmt.Sprintf("security_manifest changed relative to parent %s; security_admin approval required", comparedParentHash),
							CreatedAt:   time.Now().UTC(),
						}); err != nil {
							a.approvalMu.Unlock()
							writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to create security_manifest approval: " + err.Error()})
							return
						}
						preCreatedApprovalID = apID
						preCreatedNew = true
					}
					a.approvalMu.Unlock()
				}
			}
		}
		rec, err := a.Ledger.SubmitArtifact(r.Context(), art, "")
		if err != nil {
			if preCreatedNew && preCreatedApprovalID != "" {
				_ = a.Store.DeleteApproval(preCreatedApprovalID)
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.recordAudit(p, ns, "artifact.submit", rec.Artifact.ContentHash, "allowed", map[string]any{
			"tool_name":                rec.Artifact.Name,
			"security_manifest_change": secManifestChanged,
		})
		if secManifestChanged && preCreatedApprovalID == "" {
			apID := "apr-sec-" + strings.TrimPrefix(rec.Artifact.ContentHash, "sha256:")
			if len(apID) > 24 {
				apID = apID[:24]
			}
			a.approvalMu.Lock()
			if _, exists := a.Store.GetApproval(apID); !exists {
				var aliasURI string
				if rt, found := a.Router.FindAliasByTool(rec.Artifact.Name); found {
					aliasURI = rt.AliasURI
				}
				if err := a.Store.PutApproval(v1.ApprovalRequest{
					ID:          apID,
					ToolName:    rec.Artifact.Name,
					AliasURI:    aliasURI,
					TargetHash:  rec.Artifact.ContentHash,
					Action:      "approve_security_manifest",
					Status:      "pending",
					RequestedBy: p.ID,
					Reason:      fmt.Sprintf("security_manifest changed relative to parent %s; security_admin approval required", comparedParentHash),
					CreatedAt:   time.Now().UTC(),
				}); err != nil {
					a.approvalMu.Unlock()
					writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to create security_manifest approval: " + err.Error()})
					return
				}
				preCreatedApprovalID = apID
				preTargetHash = rec.Artifact.ContentHash
			}
			a.approvalMu.Unlock()
		}
		if preCreatedApprovalID != "" {
			a.recordAudit(p, ns, "approval.requested", preCreatedApprovalID, "allowed", map[string]any{
				"action":      "approve_security_manifest",
				"target_hash": preTargetHash,
			})
		}
		writeJSON(w, http.StatusCreated, rec)
	})

	mux.HandleFunc("GET /v1/tools/{hash}", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermArtifactRead); !ok {
				return
			}
		}
		h := r.PathValue("hash")
		rec, ok := a.Ledger.GetArtifact(h)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "artifact not found"})
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRBAC(w, r, authz.PermArtifactRead, authz.ExtractNamespace(rec.Artifact.Name), "artifact.read", h); !ok {
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"record":       rec,
			"attestations": a.Ledger.ListAttestations(h),
		})
	})

	mux.HandleFunc("POST /v1/tools/{hash}/deprecate", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		if a.rejectIfReadOnly(w) {
			return
		}
		h := r.PathValue("hash")
		rec, ok := a.Ledger.GetArtifact(h)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "artifact not found"})
			return
		}
		p, allowed := a.authorizeRBAC(w, r, authz.PermRouteManage, authz.ExtractNamespace(rec.Artifact.Name), "artifact.deprecate", h)
		if !allowed {
			return
		}
		if rec.State == model.ArtifactDeprecated {
			writeJSON(w, http.StatusOK, rec)
			return
		}
		updated, err := a.Store.UpdateArtifactState(h, model.ArtifactDeprecated, nil, nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.recordAudit(p, authz.ExtractNamespace(rec.Artifact.Name), "artifact.deprecate", h, "allowed", nil)
		writeJSON(w, http.StatusOK, updated)
	})

	mux.HandleFunc("DELETE /v1/tools/{hash}", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		if a.rejectIfReadOnly(w) {
			return
		}
		h := r.PathValue("hash")
		rec, ok := a.Ledger.GetArtifact(h)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "artifact not found"})
			return
		}
		p, allowed := a.authorizeRBAC(w, r, authz.PermRouteManage, authz.ExtractNamespace(rec.Artifact.Name), "artifact.delete", h)
		if !allowed {
			return
		}
		for _, rt := range a.Router.ListRoutes() {
			if rt.PrimaryHash == h || rt.CandidateHash == h || rt.FallbackHash == h {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":     fmt.Sprintf("artifact %s is still referenced by route %s", h, rt.AliasURI),
					"alias_uri": rt.AliasURI,
				})
				return
			}
		}
		if err := a.Store.DeleteArtifact(h); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		a.recordAudit(p, authz.ExtractNamespace(rec.Artifact.Name), "artifact.delete", h, "allowed", map[string]any{
			"tool_name": rec.Artifact.Name,
		})
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "content_hash": h})
	})

	mux.HandleFunc("GET /v1/routes", func(w http.ResponseWriter, r *http.Request) {
		routes := a.Router.ListRoutes()
		if a.Authz != nil && a.Authz.Enabled() {
			p, err := a.Authz.Authenticate(r)
			if err != nil {
				status := http.StatusUnauthorized
				if errors.Is(err, authz.ErrInvalidToken) {
					status = http.StatusForbidden
				}
				writeJSON(w, status, map[string]any{"error": err.Error()})
				return
			}
			if !authz.HasPermission(p, authz.PermRouteRead) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
				return
			}
			filtered := make([]v1.AliasRoute, 0, len(routes))
			for _, rt := range routes {
				if authz.HasNamespaceAccess(p, authz.ExtractNamespace(rt.ToolName)) {
					filtered = append(filtered, rt)
				}
			}
			routes = filtered
		}
		writeJSON(w, http.StatusOK, map[string]any{"routes": routes})
	})

	mux.HandleFunc("POST /v1/routes", func(w http.ResponseWriter, r *http.Request) {
		if !a.authorizeAdmin(w, r) {
			return
		}
		if a.rejectIfReadOnly(w) {
			return
		}
		var req struct {
			AliasURI      string             `json:"alias_uri"`
			ToolName      string             `json:"tool_name"`
			PrimaryHash   string             `json:"primary_hash"`
			CandidateHash string             `json:"candidate_hash"`
			Mode          string             `json:"mode"`
			CanaryWeight  int                `json:"canary_weight"`
			SideEffect    v1.SideEffectLevel `json:"side_effect_level"`
		}
		if !decodeStrictJSON(w, r, 1<<20, &req, false) {
			return
		}
		aliasURI := strings.TrimSpace(req.AliasURI)
		primaryHash := strings.TrimSpace(req.PrimaryHash)
		if aliasURI == "" || primaryHash == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "alias_uri and primary_hash are required"})
			return
		}
		artRec, ok := a.Store.GetArtifact(primaryHash)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("primary_hash %s not found", primaryHash)})
			return
		}
		if artRec.State != model.ArtifactActive {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("primary_hash %s is in state %s, expected active", primaryHash, artRec.State)})
			return
		}
		toolName := strings.TrimSpace(req.ToolName)
		if toolName == "" {
			toolName = artRec.Artifact.Name
		} else if toolName != artRec.Artifact.Name {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("tool_name %q does not match artifact name %q", toolName, artRec.Artifact.Name)})
			return
		}
		routeNS := authz.ExtractNamespace(toolName)
		if _, allowed := a.authorizeRBAC(w, r, authz.PermRouteManage, routeNS, "route.create", aliasURI); !allowed {
			return
		}
		sideEffect := req.SideEffect
		if sideEffect == "" {
			sideEffect = artRec.Artifact.SideEffectLevel
		}
		rt, err := a.Router.BindDirect(aliasURI, toolName, primaryHash, sideEffect)
		if err != nil {
			writeJSON(w, routeErrStatus(err), map[string]any{"error": err.Error()})
			return
		}
		if mode := strings.TrimSpace(req.Mode); (mode != "" && mode != string(model.RouteModeDirect)) || req.CanaryWeight != 0 || strings.TrimSpace(req.CandidateHash) != "" {
			if mode == "" {
				mode = string(model.RouteModeDirect)
			}
			var candPtr *string
			if strings.TrimSpace(req.CandidateHash) != "" {
				c := strings.TrimSpace(req.CandidateHash)
				candPtr = &c
			}
			rt, err = a.Router.UpdateRoutePolicy(r.Context(), aliasURI, mode, req.CanaryWeight, candPtr)
			if err != nil {
				writeJSON(w, routeErrStatus(err), map[string]any{"error": err.Error()})
				return
			}
		}
		a.recordAudit(a.callerPrincipal(r), authz.ExtractNamespace(toolName), "route.create", aliasURI, "allowed", map[string]any{
			"primary_hash": primaryHash,
			"mode":         rt.Mode,
		})
		writeJSON(w, http.StatusCreated, rt)
	})

	mux.HandleFunc("PATCH /v1/routes", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		if a.rejectIfReadOnly(w) {
			return
		}
		var req struct {
			AliasURI      string  `json:"alias_uri"`
			Mode          string  `json:"mode"`
			CanaryWeight  int     `json:"canary_weight"`
			CandidateHash *string `json:"candidate_hash"`
		}
		if !decodeStrictJSON(w, r, 1<<20, &req, false) {
			return
		}
		cur, exists := a.Store.GetRoute(strings.TrimSpace(req.AliasURI))
		if !exists {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "route not found"})
			return
		}
		p, allowed := a.authorizeRBAC(w, r, authz.PermRouteManage, authz.ExtractNamespace(cur.ToolName), "route.update", cur.AliasURI)
		if !allowed {
			return
		}
		rt, err := a.Router.UpdateRoutePolicy(r.Context(), strings.TrimSpace(req.AliasURI), strings.TrimSpace(req.Mode), req.CanaryWeight, req.CandidateHash)
		if err != nil {
			writeJSON(w, routeErrStatus(err), map[string]any{"error": err.Error()})
			return
		}
		a.recordAudit(p, authz.ExtractNamespace(rt.ToolName), "route.update", rt.AliasURI, "allowed", map[string]any{
			"mode":          rt.Mode,
			"canary_weight": rt.CanaryWeight,
		})
		writeJSON(w, http.StatusOK, rt)
	})

	mux.HandleFunc("DELETE /v1/routes", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		if a.rejectIfReadOnly(w) {
			return
		}
		aliasURI := strings.TrimSpace(r.URL.Query().Get("alias_uri"))
		if aliasURI == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "query parameter alias_uri is required"})
			return
		}
		cur, exists := a.Store.GetRoute(aliasURI)
		if !exists {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "route not found"})
			return
		}
		p, allowed := a.authorizeRBAC(w, r, authz.PermRouteManage, authz.ExtractNamespace(cur.ToolName), "route.delete", aliasURI)
		if !allowed {
			return
		}
		if err := a.Router.DeleteRoute(r.Context(), aliasURI); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		a.recordAudit(p, authz.ExtractNamespace(cur.ToolName), "route.delete", aliasURI, "allowed", nil)
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "alias_uri": aliasURI})
	})

	mux.HandleFunc("GET /v1/skills", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			p, err := a.Authz.Authenticate(r)
			if err != nil {
				writeJSON(w, authErrStatus(err), map[string]any{"error": err.Error()})
				return
			}
			if !authz.HasPermission(p, authz.PermRouteRead) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
				return
			}
			all := a.Store.ListSkills()
			filtered := make([]v1.SkillSpec, 0, len(all))
			for _, sk := range all {
				if authz.HasNamespaceAccess(p, authz.ExtractNamespace(sk.Name)) {
					filtered = append(filtered, sk)
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"skills": filtered})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"skills": a.Store.ListSkills()})
	})

	mux.HandleFunc("POST /v1/skills", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		var caller authz.Principal
		if a.Authz != nil && a.Authz.Enabled() {
			var ok bool
			caller, ok = a.authorizeRole(w, r, authz.PermRouteManage)
			if !ok {
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var sk v1.SkillSpec
		if err := json.NewDecoder(r.Body).Decode(&sk); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if strings.TrimSpace(sk.Name) == "" || strings.TrimSpace(sk.Name) != sk.Name || strings.ContainsAny(sk.Name, "/\\?#") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid skill name (cannot be empty or contain /, \\, ?, #)"})
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			skNS := authz.ExtractNamespace(sk.Name)
			p, ok := a.authorizeRBAC(w, r, authz.PermRouteManage, skNS, "skill.create", sk.Name)
			if !ok {
				return
			}
			caller = p
			for _, n := range sk.Nodes {
				refNS := authz.ExtractNamespace(n.ToolRef)
				if !authz.HasNamespaceAccess(caller, refNS) {
					a.recordAudit(caller, refNS, "skill.create", sk.Name, "denied", map[string]any{"node": n.ID, "tool_ref": n.ToolRef})
					writeJSON(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("%s: no access to tool namespace %q", authz.ErrForbidden.Error(), refNS)})
					return
				}
			}
		}
		if _, err := runtime.ValidateSkillDAG(sk); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		canon, err := hash.CanonicalJSON(normalizeSkillHashMaterial(sk))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		computed := hash.SHA256Digest(canon)
		if sk.ContentHash != "" && sk.ContentHash != computed {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("content_hash mismatch: provided %s != computed %s", sk.ContentHash, computed)})
			return
		}
		sk.ContentHash = computed
		if err := a.Store.PutSkill(sk); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			a.recordAudit(caller, authz.ExtractNamespace(sk.Name), "skill.create", sk.Name, "allowed", nil)
		}
		writeJSON(w, http.StatusCreated, sk)
	})

	mux.HandleFunc("DELETE /v1/skills/{name}", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		var caller authz.Principal
		if a.Authz != nil && a.Authz.Enabled() {
			var ok bool
			caller, ok = a.authorizeRole(w, r, authz.PermRouteManage)
			if !ok {
				return
			}
		}
		name := r.PathValue("name")
		if _, ok := a.Store.GetSkill(name); !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "skill not found"})
			return
		}
		ns := authz.ExtractNamespace(name)
		if a.Authz != nil && a.Authz.Enabled() {
			p, ok := a.authorizeRBAC(w, r, authz.PermRouteManage, ns, "skill.delete", name)
			if !ok {
				return
			}
			caller = p
		}
		if err := a.Store.DeleteSkill(name); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			a.recordAudit(caller, ns, "skill.delete", name, "allowed", nil)
		} else {
			a.recordAudit(a.callerPrincipal(r), ns, "skill.delete", name, "allowed", nil)
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "name": name})
	})

	mux.HandleFunc("POST /v1/skills/{name}/execute", func(w http.ResponseWriter, r *http.Request) {
		var caller authz.Principal
		if a.Authz != nil && a.Authz.Enabled() {
			var ok bool
			caller, ok = a.authorizeRole(w, r, authz.PermRouteManage)
			if !ok {
				return
			}
		}
		name := r.PathValue("name")
		sk, ok := a.Store.GetSkill(name)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "skill not found"})
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			skNS := authz.ExtractNamespace(sk.Name)
			p, ok := a.authorizeRBAC(w, r, authz.PermRouteManage, skNS, "skill.execute", sk.Name)
			if !ok {
				return
			}
			caller = p
			for _, n := range sk.Nodes {
				refNS := authz.ExtractNamespace(n.ToolRef)
				if !authz.HasNamespaceAccess(caller, refNS) {
					a.recordAudit(caller, refNS, "skill.execute", sk.Name, "denied", map[string]any{"node": n.ID, "tool_ref": n.ToolRef})
					writeJSON(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("%s: no access to tool namespace %q", authz.ErrForbidden.Error(), refNS)})
					return
				}
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var input map[string]any
		if r.Body != nil {
			dec := json.NewDecoder(r.Body)
			if err := dec.Decode(&input); err != nil && !errors.Is(err, io.EOF) {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			} else if err == nil {
				var trailing any
				if err2 := dec.Decode(&trailing); !errors.Is(err2, io.EOF) {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unexpected trailing JSON payload"})
					return
				}
			}
		}
		res := a.SkillEngine.Execute(r.Context(), sk, input)
		status := http.StatusOK
		if !res.Success {
			if strings.Contains(res.Error, "InputMappingError") {
				status = http.StatusBadRequest
			} else if strings.Contains(res.Error, "deadline exceeded") {
				status = http.StatusGatewayTimeout
			} else {
				status = http.StatusBadGateway
			}
		}
		writeJSON(w, status, res)
	})

	mux.HandleFunc("POST /v1/routes/promote", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req struct {
			AliasURI string `json:"alias_uri"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		routeNS := authz.ExtractNamespace(req.AliasURI)
		if cur, ok := a.Store.GetRoute(req.AliasURI); ok {
			routeNS = authz.ExtractNamespace(cur.ToolName)
		}
		if _, ok := a.authorizeRBAC(w, r, authz.PermRouteManage, routeNS, "route.promote", req.AliasURI); !ok {
			return
		}
		rt, err := a.Router.PromoteCandidate(r.Context(), req.AliasURI)
		if err != nil {
			writeJSON(w, routeErrStatus(err), map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rt)
	})

	mux.HandleFunc("POST /v1/routes/rollback", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req struct {
			AliasURI string `json:"alias_uri"`
			Reason   string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		routeNS := authz.ExtractNamespace(req.AliasURI)
		if cur, ok := a.Store.GetRoute(req.AliasURI); ok {
			routeNS = authz.ExtractNamespace(cur.ToolName)
		}
		if _, ok := a.authorizeRBAC(w, r, authz.PermRouteManage, routeNS, "route.rollback", req.AliasURI); !ok {
			return
		}
		rbStart := time.Now()
		rt, err := a.Router.InstantRollback(r.Context(), req.AliasURI, req.Reason)
		if a.Metrics != nil {
			a.Metrics.ObserveHistogram(
				"evoregistry_route_rollback_duration_seconds",
				"Instant route rollback latency distribution in seconds.",
				nil,
				time.Since(rbStart).Seconds(),
			)
		}
		if err != nil {
			writeJSON(w, routeErrStatus(err), map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rt)
	})

	mux.HandleFunc("GET /v1/incidents", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			p, err := a.Authz.Authenticate(r)
			if err != nil {
				writeJSON(w, authErrStatus(err), map[string]any{"error": err.Error()})
				return
			}
			if !authz.HasPermission(p, authz.PermArtifactRead) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
				return
			}
			var snaps []v1.ForensicSnapshot
			for _, s := range a.Store.ListSnapshots() {
				if authz.HasNamespaceAccess(p, authz.ExtractNamespace(s.ToolName)) {
					snaps = append(snaps, s)
				}
			}
			var runs []v1.EvolutionRun
			for _, rn := range a.Store.ListEvolutionRuns() {
				if authz.HasNamespaceAccess(p, authz.ExtractNamespace(rn.ToolName)) {
					runs = append(runs, rn)
				}
			}
			var polLogs []policy.DispatchLog
			var polStats policy.EngineStats
			if authz.HasPermission(p, authz.PermPolicyRead) && authz.HasNamespaceAccess(p, authz.DefaultNamespace) {
				polLogs = a.Policy.Logs()
				polStats = a.Policy.Stats()
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"snapshots":      snaps,
				"evolution_runs": runs,
				"policy_logs":    polLogs,
				"policy_stats":   polStats,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"snapshots":      a.Store.ListSnapshots(),
			"evolution_runs": a.Store.ListEvolutionRuns(),
			"policy_logs":    a.Policy.Logs(),
			"policy_stats":   a.Policy.Stats(),
		})
	})

	mux.HandleFunc("DELETE /v1/incidents/runs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		if a.rejectIfReadOnly(w) {
			return
		}
		id := r.PathValue("id")
		run, ok := a.Store.GetEvolutionRun(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "evolution run not found"})
			return
		}
		p, allowed := a.authorizeRBAC(w, r, authz.PermRouteManage, authz.ExtractNamespace(run.ToolName), "incident.run.delete", id)
		if !allowed {
			return
		}
		if err := a.Store.DeleteEvolutionRun(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if strings.EqualFold(r.URL.Query().Get("delete_snapshot"), "true") && run.SnapshotID != "" {
			if snap, sOK := a.Store.GetSnapshot(run.SnapshotID); sOK && (!a.Authz.Enabled() || authz.HasNamespaceAccess(p, authz.ExtractNamespace(snap.ToolName))) {
				_ = a.Store.DeleteSnapshot(run.SnapshotID)
			}
		}
		a.recordAudit(p, authz.ExtractNamespace(run.ToolName), "incident.run.delete", id, "allowed", nil)
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "run_id": id})
	})

	mux.HandleFunc("DELETE /v1/incidents/snapshots/{id}", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		if a.rejectIfReadOnly(w) {
			return
		}
		id := r.PathValue("id")
		snap, ok := a.Store.GetSnapshot(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "snapshot not found"})
			return
		}
		p, allowed := a.authorizeRBAC(w, r, authz.PermRouteManage, authz.ExtractNamespace(snap.ToolName), "incident.snapshot.delete", id)
		if !allowed {
			return
		}
		if err := a.Store.DeleteSnapshot(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		a.recordAudit(p, authz.ExtractNamespace(snap.ToolName), "incident.snapshot.delete", id, "allowed", nil)
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "incident_id": id})
	})

	mux.HandleFunc("POST /v1/policy/callback", a.Policy.ServeCallbackHTTP)
	mux.HandleFunc("GET /v1/policy/callbacks", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.authorizeRBAC(w, r, authz.PermPolicyRead, authz.DefaultNamespace, "policy.callbacks.read", "policy"); !ok {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"callbacks": a.Policy.PendingCallbacks(),
			"logs":      a.Policy.Logs(),
			"stats":     a.Policy.Stats(),
		})
	})

	mux.HandleFunc("GET /v1/audit/logs", func(w http.ResponseWriter, r *http.Request) {
		filterNS := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("namespace")))
		var p authz.Principal
		if a.Authz != nil && a.Authz.Enabled() {
			if filterNS != "" {
				var ok bool
				p, ok = a.authorizeRBAC(w, r, authz.PermAuditRead, filterNS, "audit.read", "audit_logs")
				if !ok {
					return
				}
			} else {
				var err error
				p, err = a.Authz.Authenticate(r)
				if err != nil {
					status := http.StatusUnauthorized
					if errors.Is(err, authz.ErrInvalidToken) {
						status = http.StatusForbidden
					}
					writeJSON(w, status, map[string]any{"error": err.Error()})
					return
				}
				if !authz.HasPermission(p, authz.PermAuditRead) {
					a.recordAudit(p, authz.DefaultNamespace, "audit.read", "audit_logs", "denied", nil)
					writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
					return
				}
			}
		}
		items := a.Audit.Query(authz.AuditFilter{
			Namespace:         filterNS,
			AllowedNamespaces: p.Namespaces,
			ActorID:           r.URL.Query().Get("actor"),
			Action:            r.URL.Query().Get("action"),
		})
		verified, brokenAt, _ := a.Audit.VerifyChain()
		writeJSON(w, http.StatusOK, map[string]any{
			"entries":        items,
			"chain_verified": verified,
			"broken_at_seq":  brokenAt,
		})
	})

	mux.HandleFunc("GET /v1/audit/verify", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			p, err := a.Authz.Authenticate(r)
			if err != nil {
				status := http.StatusUnauthorized
				if errors.Is(err, authz.ErrInvalidToken) {
					status = http.StatusForbidden
				}
				writeJSON(w, status, map[string]any{"error": err.Error()})
				return
			}
			if !authz.HasPermission(p, authz.PermAuditRead) {
				a.recordAudit(p, authz.DefaultNamespace, "audit.verify", "audit_logs", "denied", nil)
				writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
				return
			}
		}
		verified, brokenAt, err := a.Audit.VerifyChain()
		resp := map[string]any{
			"verified":      verified,
			"broken_at_seq": brokenAt,
		}
		if err != nil {
			resp["error"] = err.Error()
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("GET /v1/audit/export", func(w http.ResponseWriter, r *http.Request) {
		filterNS := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("namespace")))
		var p authz.Principal
		targetNS := filterNS
		if a.Authz != nil && a.Authz.Enabled() {
			if filterNS != "" {
				var ok bool
				p, ok = a.authorizeRBAC(w, r, authz.PermAuditExport, filterNS, "audit.export", "audit_logs")
				if !ok {
					return
				}
			} else {
				var err error
				p, err = a.Authz.Authenticate(r)
				if err != nil {
					status := http.StatusUnauthorized
					if errors.Is(err, authz.ErrInvalidToken) {
						status = http.StatusForbidden
					}
					writeJSON(w, status, map[string]any{"error": err.Error()})
					return
				}
				if !authz.HasPermission(p, authz.PermAuditExport) {
					a.recordAudit(p, authz.DefaultNamespace, "audit.export", "audit_logs", "denied", nil)
					writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
					return
				}
				if len(p.Namespaces) > 0 {
					targetNS = p.Namespaces[0]
				}
			}
		} else if targetNS == "" {
			targetNS = authz.DefaultNamespace
		}
		format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		if format == "" {
			format = "ndjson"
		}
		filter := authz.AuditFilter{
			Namespace:         filterNS,
			AllowedNamespaces: p.Namespaces,
		}
		var buf strings.Builder
		var receipt authz.ExportReceipt
		var expErr error
		switch format {
		case "ndjson", "jsonl":
			receipt, expErr = a.Audit.ExportNDJSON(&buf, filter)
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set("Content-Disposition", `attachment; filename="evoregistry-audit.ndjson"`)
		case "csv":
			receipt, expErr = a.Audit.ExportCSV(&buf, filter)
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="evoregistry-audit.csv"`)
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("unsupported export format %q (expected ndjson or csv)", format)})
			return
		}
		if expErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": expErr.Error()})
			return
		}
		a.recordAudit(p, targetNS, "audit.export", "audit_logs", "allowed", map[string]any{
			"format":        receipt.Format,
			"count":         receipt.Count,
			"export_sha256": receipt.ExportSHA256,
		})
		w.Header().Set("X-Audit-Chain-Head", receipt.ChainHeadHash)
		w.Header().Set("X-Audit-Export-SHA256", receipt.ExportSHA256)
		w.Header().Set("X-Audit-Verified", fmt.Sprintf("%t", receipt.Verified))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, buf.String())
	})

	mux.HandleFunc("GET /v1/darwin/budget", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRBAC(w, r, authz.PermRouteRead, authz.DefaultNamespace, "darwin.budget.read", "budget"); !ok {
				return
			}
		}
		writeJSON(w, http.StatusOK, a.Darwin.BudgetSnapshot())
	})

	mux.HandleFunc("GET /v1/vcr", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			p, err := a.Authz.Authenticate(r)
			if err != nil {
				writeJSON(w, authErrStatus(err), map[string]any{"error": err.Error()})
				return
			}
			if !authz.HasPermission(p, authz.PermVCRRead) {
				a.recordAudit(p, authz.DefaultNamespace, "vcr.read", "vcr", "denied", nil)
				writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
				return
			}
			all := a.VCR.ListCassettes()
			filtered := make([]v1.VCRCassette, 0, len(all))
			for _, c := range all {
				if authz.HasNamespaceAccess(p, authz.ExtractNamespace(c.ToolName)) {
					filtered = append(filtered, c)
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"cassettes": filtered})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"cassettes": a.VCR.ListCassettes()})
	})

	mux.HandleFunc("POST /v1/vcr", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		var c v1.VCRCassette
		if !decodeStrictJSON(w, r, 2<<20, &c, false) {
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			ns := authz.ExtractNamespace(c.ToolName)
			if _, ok := a.authorizeRBAC(w, r, authz.PermRouteManage, ns, "vcr.create", c.Key); !ok {
				return
			}
		}
		if strings.TrimSpace(c.Key) == "" {
			if strings.TrimSpace(c.Method) != "" && strings.TrimSpace(c.URL) != "" {
				c.Key = strings.ToUpper(strings.TrimSpace(c.Method)) + " " + strings.TrimSpace(c.URL)
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "vcr key or method+url is required"})
				return
			}
		}
		var bodyBytes []byte
		if c.ResponseBodyB64 != "" {
			decoded, err := base64.StdEncoding.DecodeString(c.ResponseBodyB64)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid response_body_b64"})
				return
			}
			if len(decoded) > 1<<20 {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "vcr response_body_b64 exceeds 1MB limit"})
				return
			}
			bodyBytes = decoded
		}
		var respHdr http.Header
		if len(c.ResponseHeaders) > 0 {
			respHdr = http.Header(c.ResponseHeaders)
		}
		if err := a.VCR.RecordCassetteErr(c.Key, c.ToolName, c.ContentHash, v1.HTTPExchange{
			RequestMethod:      c.Method,
			RequestURL:         c.URL,
			RequestHeaders:     c.RequestHeaders,
			ResponseStatus:     c.StatusCode,
			ResponseBodySample: string(bodyBytes),
		}, respHdr, bodyBytes); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		// 查回已脱敏落盘的规范化 key
		savedKey := c.Key
		if saved, ok := a.Store.GetVCRCassette(savedKey); ok {
			writeJSON(w, http.StatusCreated, saved)
			return
		}
		all := a.VCR.ListCassettes()
		if len(all) > 0 {
			for _, item := range all {
				if item.Method == c.Method && item.ToolName == c.ToolName && item.StatusCode == c.StatusCode {
					writeJSON(w, http.StatusCreated, item)
					return
				}
			}
		}
		writeJSON(w, http.StatusCreated, c)
	})

	mux.HandleFunc("DELETE /v1/vcr", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		key := strings.TrimSpace(r.URL.Query().Get("key"))
		if key == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "query parameter key is required"})
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			ns := authz.DefaultNamespace
			redKey := telemetry.NewRedactor().RedactString(key)
			for _, item := range a.VCR.ListCassettes() {
				if item.Key == key || item.Key == redKey {
					ns = authz.ExtractNamespace(item.ToolName)
					break
				}
			}
			if _, ok := a.authorizeRBAC(w, r, authz.PermRouteManage, ns, "vcr.delete", key); !ok {
				return
			}
		}
		if err := a.VCR.Delete(key); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "key": key})
	})

	mux.HandleFunc("GET /v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			p, err := a.Authz.Authenticate(r)
			if err != nil {
				status := http.StatusUnauthorized
				if errors.Is(err, authz.ErrInvalidToken) {
					status = http.StatusForbidden
				}
				writeJSON(w, status, map[string]any{"error": err.Error()})
				return
			}
			if !authz.HasPermission(p, authz.PermApprovalRead) {
				a.recordAudit(p, authz.DefaultNamespace, "approval.list", "approvals", "denied", nil)
				writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
				return
			}
			all, listErr := listApprovalsFailClosed(a.Store)
			if listErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": listErr.Error()})
				return
			}
			filtered := make([]v1.ApprovalRequest, 0, len(all))
			for _, ap := range all {
				if authz.HasNamespaceAccess(p, authz.ExtractNamespace(ap.ToolName)) {
					filtered = append(filtered, ap)
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"approvals": filtered})
			return
		}
		all, listErr := listApprovalsFailClosed(a.Store)
		if listErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": listErr.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"approvals": all})
	})

	mux.HandleFunc("POST /v1/approvals/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		a.approvalMu.Lock()
		defer a.approvalMu.Unlock()
		ap, ok, apErr := getApprovalFailClosed(a.Store, r.PathValue("id"))
		if apErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": apErr.Error()})
			return
		}
		if !ok {
			if a.Authz != nil && a.Authz.Enabled() {
				if _, err := a.Authz.Authenticate(r); err != nil {
					writeJSON(w, authErrStatus(err), map[string]any{"error": err.Error()})
					return
				}
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval not found"})
			return
		}
		requiredPerm := authz.PermApprovalRelease
		if ap.Action == "approve_security_manifest" {
			requiredPerm = authz.PermApprovalSecurityManifest
		}
		apNS := authz.ExtractNamespace(ap.ToolName)
		p, allowed := a.authorizeRBAC(w, r, requiredPerm, apNS, "approval.approve", ap.ID)
		if !allowed {
			return
		}
		// 强制职责分离（SoD）：禁止自提自批
		if a.Authz != nil && a.Authz.Enabled() && ap.RequestedBy != "" && strings.EqualFold(ap.RequestedBy, p.ID) {
			a.recordAudit(p, apNS, "approval.approve", ap.ID, "denied", map[string]any{"reason": "self-approval forbidden (SoD)"})
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "self-approval is forbidden (segregation of duties)"})
			return
		}
		var req struct {
			ReviewedBy string `json:"reviewed_by"`
			Comment    string `json:"comment"`
		}
		if !decodeStrictJSON(w, r, 1<<20, &req, true) {
			return
		}
		reviewer := p.ID
		if !a.Authz.Enabled() && strings.TrimSpace(req.ReviewedBy) != "" {
			reviewer = strings.TrimSpace(req.ReviewedBy)
		}
		if ap.Status != "pending" {
			writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("approval %s is already %s", ap.ID, ap.Status)})
			return
		}
		if !a.ensureAuditWritable(w, "approval.approved", ap.ID) {
			return
		}

		// 先落盘 approved 状态，再执行状态推进与路由切换；若失败则原子回滚审批状态
		prevAp := ap
		now := time.Now().UTC()
		ap.Status = "approved"
		ap.ReviewedBy = reviewer
		ap.Comment = req.Comment
		ap.ReviewedAt = &now
		if err := updateApprovalPendingCAS(a.Store, ap); err != nil {
			if errors.Is(err, store.ErrApprovalConflict) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("approval %s is no longer pending", ap.ID)})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}

		var updatedRoute *v1.AliasRoute
		var routeErr error
		var internalErr error
		switch ap.Action {
		case "unquarantine":
			var rt v1.AliasRoute
			rt, routeErr = a.Router.Unquarantine(r.Context(), ap.AliasURI, ap.TargetHash, reviewer, req.Comment)
			if routeErr == nil {
				updatedRoute = &rt
			}
		case "approve_security_manifest":
			if ap.TargetHash != "" {
				blocked, blkErr := hasOtherPendingApproval(a.Store, ap.TargetHash, ap.ID)
				if blkErr != nil {
					internalErr = blkErr
				} else if !blocked {
					rec, exists, getErr := getArtifactFailClosed(a.Store, ap.TargetHash)
					if getErr != nil {
						internalErr = getErr
					} else if exists && rec.State == model.ArtifactTesting {
						att := &v1.Attestation{
							ContentHash: ap.TargetHash,
							Stage:       "security_manifest_approval",
							Verdict:     "approved",
							Summary:     "security_manifest change approved by " + reviewer,
							IssuedBy:    reviewer,
						}
						_, routeErr = a.Ledger.TransitionWithAttestation(r.Context(), ap.TargetHash, model.ArtifactActive, att, nil)
					}
				}
			}
		default: // promote_write_tool
			canRollout := false
			if ap.TargetHash != "" {
				blocked, blkErr := hasOtherPendingApproval(a.Store, ap.TargetHash, ap.ID)
				if blkErr != nil {
					internalErr = blkErr
				} else if !blocked {
					rec, exists, getErr := getArtifactFailClosed(a.Store, ap.TargetHash)
					if getErr != nil {
						internalErr = getErr
					} else if exists {
						if rec.State == model.ArtifactTesting {
							att := &v1.Attestation{
								ContentHash: ap.TargetHash,
								Stage:       "write_tool_approval",
								Verdict:     "approved",
								Summary:     "non_idempotent write tool approved by " + reviewer,
								IssuedBy:    reviewer,
							}
							if _, routeErr = a.Ledger.TransitionWithAttestation(r.Context(), ap.TargetHash, model.ArtifactActive, att, nil); routeErr == nil {
								canRollout = true
							}
						} else if rec.State == model.ArtifactActive {
							canRollout = true
						}
					}
				}
			}
			if internalErr == nil && routeErr == nil && canRollout && ap.AliasURI != "" {
				primaryHealthy := true
				curRt, found, rtErr := getRouteFailClosed(a.Store, ap.AliasURI)
				if rtErr != nil {
					internalErr = rtErr
				} else if found {
					pRec, exists, pErr := getArtifactFailClosed(a.Store, curRt.PrimaryHash)
					if pErr != nil {
						internalErr = pErr
					} else if exists && pRec.State != model.ArtifactActive {
						primaryHealthy = false
					}
				}
				if internalErr == nil {
					var rt v1.AliasRoute
					rt, routeErr = a.Router.StartCandidateRollout(r.Context(), ap.AliasURI, ap.TargetHash, primaryHealthy, 5)
					if routeErr == nil {
						updatedRoute = &rt
					}
				}
			}
		}
		if internalErr != nil || routeErr != nil {
			if rbErr := rollbackApprovalCAS(a.Store, ap.Status, prevAp); rbErr != nil {
				slog.Error("failed to rollback approval after route/ledger error", "approval_id", ap.ID, "error", rbErr)
			}
			if internalErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": internalErr.Error()})
				return
			}
			writeJSON(w, routeErrStatus(routeErr), map[string]any{"error": routeErr.Error()})
			return
		}

		if !a.recordAuditStrict(w, p, apNS, "approval.approved", ap.ID, "allowed", map[string]any{
			"action":      ap.Action,
			"target_hash": ap.TargetHash,
			"alias_uri":   ap.AliasURI,
			"comment":     ap.Comment,
		}) {
			slog.Error("approval state committed before strict audit failure", "approval_id", ap.ID, "action", ap.Action, "target_hash", ap.TargetHash)
			return
		}
		if a.Bus != nil {
			_ = a.Bus.Publish(r.Context(), cloudevents.NewEvent(
				cloudevents.EventApprovalResolved,
				"evoregistry://core/approval",
				ap.ID,
				map[string]any{
					"approval_id": ap.ID,
					"status":      ap.Status,
					"action":      ap.Action,
					"reviewed_by": ap.ReviewedBy,
					"target_hash": ap.TargetHash,
					"alias_uri":   ap.AliasURI,
				},
			))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"approval": ap,
			"route":    updatedRoute,
		})
	})

	mux.HandleFunc("POST /v1/approvals/{id}/reject", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		a.approvalMu.Lock()
		defer a.approvalMu.Unlock()
		ap, ok, apErr := getApprovalFailClosed(a.Store, r.PathValue("id"))
		if apErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": apErr.Error()})
			return
		}
		if !ok {
			if a.Authz != nil && a.Authz.Enabled() {
				if _, err := a.Authz.Authenticate(r); err != nil {
					writeJSON(w, authErrStatus(err), map[string]any{"error": err.Error()})
					return
				}
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval not found"})
			return
		}
		requiredPerm := authz.PermApprovalRelease
		if ap.Action == "approve_security_manifest" {
			requiredPerm = authz.PermApprovalSecurityManifest
		}
		apNS := authz.ExtractNamespace(ap.ToolName)
		p, allowed := a.authorizeRBAC(w, r, requiredPerm, apNS, "approval.reject", ap.ID)
		if !allowed {
			return
		}
		if a.Authz != nil && a.Authz.Enabled() && ap.RequestedBy != "" && strings.EqualFold(ap.RequestedBy, p.ID) {
			a.recordAudit(p, apNS, "approval.reject", ap.ID, "denied", map[string]any{"reason": "self-reject forbidden (SoD)"})
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "self-review is forbidden (segregation of duties)"})
			return
		}
		var req struct {
			ReviewedBy string `json:"reviewed_by"`
			Comment    string `json:"comment"`
		}
		if !decodeStrictJSON(w, r, 1<<20, &req, true) {
			return
		}
		reviewer := p.ID
		if !a.Authz.Enabled() && strings.TrimSpace(req.ReviewedBy) != "" {
			reviewer = strings.TrimSpace(req.ReviewedBy)
		}
		if ap.Status != "pending" {
			writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("approval %s is already %s", ap.ID, ap.Status)})
			return
		}
		if !a.ensureAuditWritable(w, "approval.rejected", ap.ID) {
			return
		}
		prevAp := ap
		now := time.Now().UTC()
		ap.Status = "rejected"
		ap.ReviewedBy = reviewer
		ap.Comment = req.Comment
		ap.ReviewedAt = &now
		if err := updateApprovalPendingCAS(a.Store, ap); err != nil {
			if errors.Is(err, store.ErrApprovalConflict) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("approval %s is no longer pending", ap.ID)})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if !a.recordAuditStrict(w, p, apNS, "approval.rejected", ap.ID, "allowed", map[string]any{
			"action":      ap.Action,
			"target_hash": ap.TargetHash,
			"alias_uri":   ap.AliasURI,
			"comment":     ap.Comment,
		}) {
			if rbErr := rollbackApprovalCAS(a.Store, ap.Status, prevAp); rbErr != nil {
				slog.Error("failed to rollback approval after strict audit failure", "approval_id", ap.ID, "error", rbErr)
			}
			return
		}
		if a.Bus != nil {
			_ = a.Bus.Publish(r.Context(), cloudevents.NewEvent(
				cloudevents.EventApprovalResolved,
				"evoregistry://core/approval",
				ap.ID,
				map[string]any{
					"approval_id": ap.ID,
					"status":      ap.Status,
					"action":      ap.Action,
					"reviewed_by": ap.ReviewedBy,
					"target_hash": ap.TargetHash,
					"alias_uri":   ap.AliasURI,
				},
			))
		}
		writeJSON(w, http.StatusOK, map[string]any{"approval": ap})
	})

	mux.HandleFunc("DELETE /v1/approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermRouteManage); !ok {
				return
			}
		}
		if a.rejectIfReadOnly(w) {
			return
		}
		id := r.PathValue("id")
		a.approvalMu.Lock()
		defer a.approvalMu.Unlock()
		ap, ok, apErr := getApprovalFailClosed(a.Store, id)
		if apErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": apErr.Error()})
			return
		}
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval not found"})
			return
		}
		p, allowed := a.authorizeRBAC(w, r, authz.PermRouteManage, authz.ExtractNamespace(ap.ToolName), "approval.delete", id)
		if !allowed {
			return
		}
		// 防绕过 D5：严禁非 super_admin 删除待审批工单
		isSuperAdmin := false
		for _, r := range p.Roles {
			if r == authz.RoleSuperAdmin {
				isSuperAdmin = true
				break
			}
		}
		if a.Authz != nil && a.Authz.Enabled() && ap.Status == "pending" && !isSuperAdmin {
			a.recordAudit(p, authz.ExtractNamespace(ap.ToolName), "approval.delete", id, "denied", map[string]any{"reason": "cannot delete pending approval"})
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "cannot delete pending approval without super_admin role"})
			return
		}
		if err := a.Store.DeleteApproval(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		a.recordAudit(p, authz.ExtractNamespace(ap.ToolName), "approval.delete", id, "allowed", nil)
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "id": id})
	})

	mux.HandleFunc("POST /v1/routes/unquarantine", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRole(w, r, authz.PermApprovalRelease); !ok {
				return
			}
		}
		var req struct {
			AliasURI   string `json:"alias_uri"`
			TargetHash string `json:"target_hash"`
			Approver   string `json:"approver"`
			Reason     string `json:"reason"`
		}
		if !decodeStrictJSON(w, r, 1<<20, &req, false) {
			return
		}
		routeNS := authz.DefaultNamespace
		if curRt, found := a.Store.GetRoute(req.AliasURI); found {
			routeNS = authz.ExtractNamespace(curRt.ToolName)
		} else {
			routeNS = authz.ExtractNamespace(req.AliasURI)
		}
		p, allowed := a.authorizeRBAC(w, r, authz.PermApprovalRelease, routeNS, "route.unquarantine", req.AliasURI)
		if !allowed {
			return
		}
		approver := p.ID
		if (a.Authz == nil || !a.Authz.Enabled()) && strings.TrimSpace(req.Approver) != "" {
			approver = strings.TrimSpace(req.Approver)
		}
		a.approvalMu.Lock()
		defer a.approvalMu.Unlock()
		// SoD：检查待审批 unquarantine 工单不可自提自批（Fail-Closed）
		if a.Authz != nil && a.Authz.Enabled() {
			approvals, listErr := listApprovalsFailClosed(a.Store)
			if listErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": listErr.Error()})
				return
			}
			for _, ap := range approvals {
				if ap.Status == "pending" && ap.Action == "unquarantine" && ap.AliasURI == req.AliasURI &&
					ap.RequestedBy != "" && strings.EqualFold(ap.RequestedBy, p.ID) {
					a.recordAudit(p, routeNS, "route.unquarantine", req.AliasURI, "denied", map[string]any{"reason": "self-approval forbidden (SoD)"})
					writeJSON(w, http.StatusForbidden, map[string]any{"error": "self-approval is forbidden (segregation of duties)"})
					return
				}
			}
		}
		if !a.ensureAuditWritable(w, "route.unquarantine", req.AliasURI) {
			return
		}
		rt, err := a.Router.Unquarantine(r.Context(), req.AliasURI, req.TargetHash, approver, req.Reason)
		if err != nil {
			writeJSON(w, routeErrStatus(err), map[string]any{"error": err.Error()})
			return
		}
		if !a.recordAuditStrict(w, p, routeNS, "route.unquarantine", req.AliasURI, "allowed", map[string]any{
			"target_hash": req.TargetHash,
			"approver":    approver,
			"reason":      req.Reason,
		}) {
			slog.Error("route unquarantined before strict audit failure", "alias_uri", req.AliasURI, "target_hash", req.TargetHash)
			return
		}
		// 精确关闭匹配 rt.PrimaryHash 的 pending unquarantine 工单（防止 req.TargetHash=="" 误关他哈希工单，并采用 CAS 避免覆盖并发 rejected）
		now := time.Now().UTC()
		if closeApprovals, listErr := listApprovalsFailClosed(a.Store); listErr != nil {
			slog.Error("failed to list approvals while closing unquarantine tickets", "alias_uri", req.AliasURI, "error", listErr)
		} else {
			for _, ap := range closeApprovals {
				if ap.Status == "pending" && ap.Action == "unquarantine" && ap.AliasURI == req.AliasURI && ap.TargetHash == rt.PrimaryHash {
					ap.Status = "approved"
					ap.ReviewedBy = approver
					ap.Comment = req.Reason
					ap.ReviewedAt = &now
					if casErr := updateApprovalPendingCAS(a.Store, ap); casErr != nil && !errors.Is(casErr, store.ErrApprovalConflict) {
						slog.Error("failed to close pending unquarantine approval via CAS", "approval_id", ap.ID, "error", casErr)
					}
				}
			}
		}
		for _, run := range a.Store.ListEvolutionRuns() {
			if run.AliasURI == req.AliasURI && run.State == string(model.RunQuarantined) {
				runID := run.RunID
				feedback := "unquarantined by " + approver + ": " + req.Reason
				if casSt, ok := a.Store.(store.EvolutionRunCASStore); ok {
					for retry := 0; retry < 3; retry++ {
						cur, exists := a.Store.GetEvolutionRun(runID)
						if !exists || cur.State != string(model.RunQuarantined) {
							break
						}
						ver := cur.Version
						if ver <= 0 {
							ver = 1
						}
						cur.LastFeedback = feedback
						if _, casErr := casSt.PutEvolutionRunCAS(ver, cur); casErr != nil {
							if errors.Is(casErr, store.ErrEvolutionRunConflict) {
								continue
							}
							slog.Warn("failed to update unquarantined evolution run via CAS", "run_id", runID, "error", casErr)
						}
						break
					}
				} else {
					run.LastFeedback = feedback
					_ = a.Store.PutEvolutionRun(run)
				}
			}
		}
		writeJSON(w, http.StatusOK, rt)
	})

	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRBAC(w, r, authz.PermAuditRead, authz.DefaultNamespace, "events.read", "events"); !ok {
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": a.Bus.RecentEvents(50)})
	})

	if wb, ok := a.Bus.(*events.WebhookBus); ok {
		mux.HandleFunc("POST /v1/events/ingest", func(w http.ResponseWriter, r *http.Request) {
			if strings.TrimSpace(a.Config.EventBusWebhookSecret) == "" && !a.authorizeAdmin(w, r) {
				return
			}
			wb.ServeHTTP(w, r)
		})
	}

	mux.HandleFunc("GET /v1/outbox", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			if _, ok := a.authorizeRBAC(w, r, authz.PermAuditRead, authz.DefaultNamespace, "outbox.read", "outbox"); !ok {
				return
			}
		}
		var stats ledger.OutboxRelayStats
		if a.OutboxRelay != nil {
			stats = a.OutboxRelay.Stats()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"records": a.Store.ListOutbox(),
			"stats":   stats,
		})
	})

	mux.HandleFunc("POST /v1/outbox/{id}/replay", func(w http.ResponseWriter, r *http.Request) {
		if !a.authorizeAdmin(w, r) {
			return
		}
		if a.rejectIfReadOnly(w) {
			return
		}
		id := r.PathValue("id")
		cur, ok := a.Store.GetOutbox(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "outbox event not found"})
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			evNS := authz.DefaultNamespace
			if tn, ok := cur.Event.Data["tool_name"].(string); ok && tn != "" {
				evNS = authz.ExtractNamespace(tn)
			}
			if _, ok := a.authorizeRBAC(w, r, authz.PermRouteManage, evNS, "outbox.replay", id); !ok {
				return
			}
		}
		if cur.Status != store.OutboxStatusDeadLetter {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": fmt.Sprintf("outbox event %s is %s, not %s", id, cur.Status, store.OutboxStatusDeadLetter),
			})
			return
		}
		if a.OutboxRelay == nil {
			rec, err := a.Store.RequeueDeadLetter(id)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, rec)
			return
		}
		rec, err := a.OutboxRelay.ReplayEvent(r.Context(), id)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "record": rec})
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})

	mux.HandleFunc("DELETE /v1/outbox/{id}", func(w http.ResponseWriter, r *http.Request) {
		if a.rejectIfReadOnly(w) {
			return
		}
		var caller authz.Principal
		if a.Authz != nil && a.Authz.Enabled() {
			var ok bool
			caller, ok = a.authorizeRole(w, r, authz.PermRouteManage)
			if !ok {
				return
			}
		}
		id := r.PathValue("id")
		cur, ok := a.Store.GetOutbox(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "outbox event not found"})
			return
		}
		evNS := authz.DefaultNamespace
		if tn, ok := cur.Event.Data["tool_name"].(string); ok && tn != "" {
			evNS = authz.ExtractNamespace(tn)
		}
		if a.Authz != nil && a.Authz.Enabled() {
			p, ok := a.authorizeRBAC(w, r, authz.PermRouteManage, evNS, "outbox.delete", id)
			if !ok {
				return
			}
			caller = p
		}
		if err := a.Store.DeleteOutbox(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if a.Authz != nil && a.Authz.Enabled() {
			a.recordAudit(caller, evNS, "outbox.delete", id, "allowed", nil)
		} else {
			a.recordAudit(a.callerPrincipal(r), evNS, "outbox.delete", id, "allowed", nil)
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "event_id": id})
	})

	mux.HandleFunc("POST /v1/demo/trigger-evolution", func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(strings.TrimSpace(a.Config.Mode), "dev") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "demo endpoint is disabled outside dev mode"})
			return
		}
		if !a.authorizeAdmin(w, r) {
			return
		}
		if a.rejectIfReadOnly(w) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req struct {
			Mode string `json:"mode"` // heal | quarantine
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Mode == "" {
			req.Mode = "heal"
		}
		summary, err := a.TriggerDemoScenario(r.Context(), req.Mode)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, summary)
	})

	// 原生 MCP Streamable HTTP 端点（支持 POST / GET SSE / DELETE）与传统 GET /mcp/sse 兼容端点（统一接入 RBAC）
	mux.Handle("/mcp", a.wrapMCPAuth(a.MCP))
	mux.HandleFunc("GET /mcp/sse", a.wrapMCPAuthFunc(a.MCP.ServeLegacySSE))

	promHandler := a.Metrics.PrometheusHandler(a.refreshRuntimeGauges)
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() && !a.Authz.DevMode() {
			if _, ok := a.authorizeRole(w, r, authz.PermAuditRead); !ok {
				return
			}
		}
		promHandler(w, r)
	})
	mux.HandleFunc("GET /v1/observability/traces", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.authorizeRBAC(w, r, authz.PermAuditRead, authz.DefaultNamespace, "observability.traces", "traces"); !ok {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"spans": a.Tracer.RecentSpans(50)})
	})

	secMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
	return observability.HTTPMiddleware(a.Metrics, a.Tracer, secMux)
}

func (a *Application) refreshRuntimeGauges() {
	if a.Metrics == nil {
		return
	}
	var quarantined float64
	for _, rt := range a.Router.ListRoutes() {
		if rt.Mode == "quarantined_open" {
			quarantined++
		}
	}
	a.Metrics.SetGauge("evoregistry_routes_quarantined", "Number of routes currently in quarantined_open state.", nil, quarantined)

	var pendingApprovals float64
	for _, ap := range a.Store.ListApprovals() {
		if ap.Status == "pending" {
			pendingApprovals++
		}
	}
	a.Metrics.SetGauge("evoregistry_approvals_pending", "Number of pending human approval requests.", nil, pendingApprovals)

	var pendingOutbox float64
	for _, ev := range a.Store.ListOutbox() {
		if ev.Status == "pending" || ev.Status == "" {
			pendingOutbox++
		}
	}
	a.Metrics.SetGauge("evoregistry_outbox_pending", "Number of pending transactional outbox events.", nil, pendingOutbox)

	runCounts := map[string]float64{
		"open":        0,
		"mutating":    0,
		"verifying":   0,
		"promoted":    0,
		"quarantined": 0,
	}
	for _, run := range a.Store.ListEvolutionRuns() {
		runCounts[run.State]++
	}
	for state, cnt := range runCounts {
		a.Metrics.SetGauge("evoregistry_darwin_runs", "Current count of Darwin evolution runs by state.", map[string]string{"state": state}, cnt)
	}
}

// TriggerDemoScenario 在本地 --dev 模式下通过真实 MCP 调用驱动全链路故障注入、脱敏自愈或 3 次熔断演示。
func (a *Application) TriggerDemoScenario(ctx context.Context, mode string) (map[string]any, error) {
	a.Runner.SetUpstreamSchemaV2Mode(true)
	if a.Provider != nil {
		a.Provider.SetForceUnsafe(mode == "quarantine")
	}

	aliasURI := "tool:search_financial_report@stable"
	// 连续通过 MCP 发起调用触发 SLA 跌破与演化闭环
	for i := 0; i < 6; i++ {
		params, _ := json.Marshal(map[string]any{
			"name": aliasURI,
			"arguments": map[string]any{
				"ticker":  "NVDA",
				"year":    2025,
				"api_key": "sk-demo-secret-key-9999",
			},
		})
		_ = a.MCP.HandleRequest(ctx, mcp.RPCRequest{
			JSONRPC: "2.0",
			ID:      fmt.Sprintf("demo-%d", i+1),
			Method:  "tools/call",
			Params:  params,
		})
	}

	return map[string]any{
		"mode":           mode,
		"routes":         a.Router.ListRoutes(),
		"evolution_runs": a.Store.ListEvolutionRuns(),
	}, nil
}

func defaultSeedSource(executorMode string) string {
	switch executorMode {
	case "subprocess", "container", "microvm", "firecracker", "wasmtime":
		return `def execute(params):
    ticker = params.get("ticker", "NVDA")
    year = int(params.get("year", 2025))
    return {
        "revenue_usd": 120500000000.0 if ticker == "NVDA" else float(year * 1000000),
        "source_url": "https://api.sec.gov/v1/company/" + ticker + "/financials",
    }
`
	}
	return `def execute(params):
    # v1 implementation reads legacy field 'annual_revenue'
    url = "https://api.sec.gov/v1/company/" + params["ticker"] + "/financials"
    rev = resp_json["data"]["annual_revenue"]
    return {"revenue_usd": rev, "source_url": url}
`
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any, allowEmpty bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return true
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return false
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unexpected trailing JSON payload"})
		return false
	}
	return true
}

func (a *Application) authorizeAdmin(w http.ResponseWriter, r *http.Request) bool {
	if a.Authz != nil {
		p, err := a.Authz.Authenticate(r)
		if err != nil {
			status := http.StatusUnauthorized
			if errors.Is(err, authz.ErrInvalidToken) {
				status = http.StatusForbidden
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return false
		}
		if !authz.HasPermission(p, authz.PermRouteManage) {
			a.recordAudit(p, authz.DefaultNamespace, "admin.auth", r.URL.Path, "denied", nil)
			writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
			return false
		}
		return true
	}
	expected := strings.TrimSpace(a.Config.AdminToken)
	if expected == "" {
		mode := strings.ToLower(strings.TrimSpace(a.Config.Mode))
		if mode == "" || mode == "dev" {
			return true
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "admin_token must be configured in non-dev mode"})
		return false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing bearer admin token"})
		return false
	}
	provided := strings.TrimSpace(auth[len(prefix):])
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "invalid admin token"})
		return false
	}
	return true
}

func (a *Application) authorizeRBAC(w http.ResponseWriter, r *http.Request, perm authz.Permission, namespace, action, resource string) (authz.Principal, bool) {
	if a.Authz == nil {
		return authz.Principal{ID: "dev-local", Roles: []authz.Role{authz.RoleSuperAdmin}, Namespaces: []string{authz.WildcardNS}}, true
	}
	p, err := a.Authz.Authenticate(r)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, authz.ErrInvalidToken) {
			status = http.StatusForbidden
		}
		a.recordAudit(authz.Principal{ID: "anonymous"}, namespace, action, resource, "denied", map[string]any{"reason": err.Error()})
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return authz.Principal{}, false
	}
	if err := a.Authz.Authorize(p, perm, namespace); err != nil {
		a.recordAudit(p, namespace, action, resource, "denied", map[string]any{"required_permission": perm, "reason": err.Error()})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return authz.Principal{}, false
	}
	return p, true
}

func (a *Application) recordAudit(p authz.Principal, namespace, action, resource, outcome string, details map[string]any) {
	if a.Audit == nil {
		return
	}
	if _, err := a.Audit.RecordErr(authz.AuditEntry{
		Namespace:  namespace,
		ActorID:    p.ID,
		ActorRoles: p.Roles,
		Action:     action,
		Resource:   resource,
		Outcome:    outcome,
		Details:    details,
	}); err != nil {
		slog.Error("audit log record failed",
			"namespace", namespace,
			"action", action,
			"resource", resource,
			"outcome", outcome,
			"error", err,
		)
	}
}

func (a *Application) ensureAuditWritable(w http.ResponseWriter, action, resource string) bool {
	if a.Audit == nil {
		return true
	}
	if err := a.Audit.CheckWritable(); err != nil {
		slog.Error("audit log preflight check failed",
			"action", action,
			"resource", resource,
			"error", err,
		)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "audit log unavailable"})
		return false
	}
	return true
}

func (a *Application) recordAuditStrict(w http.ResponseWriter, p authz.Principal, namespace, action, resource, outcome string, details map[string]any) bool {
	if a.Audit == nil {
		return true
	}
	if _, err := a.Audit.RecordErr(authz.AuditEntry{
		Namespace:  namespace,
		ActorID:    p.ID,
		ActorRoles: p.Roles,
		Action:     action,
		Resource:   resource,
		Outcome:    outcome,
		Details:    details,
	}); err != nil {
		slog.Error("strict audit log record failed",
			"namespace", namespace,
			"action", action,
			"resource", resource,
			"outcome", outcome,
			"error", err,
		)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "audit log persistence failed"})
		return false
	}
	return true
}

func normalizeSkillHashMaterial(sk v1.SkillSpec) map[string]any {
	normNodes := make([]map[string]any, len(sk.Nodes))
	for i, n := range sk.Nodes {
		item := map[string]any{
			"id":       n.ID,
			"tool_ref": n.ToolRef,
		}
		if len(n.DependsOn) > 0 {
			item["depends_on"] = n.DependsOn
		}
		if n.TimeoutMS > 0 {
			item["timeout_ms"] = n.TimeoutMS
		}
		if len(n.InputMapping) > 0 {
			item["input_mapping"] = n.InputMapping
		}
		if n.OnFailure != "" {
			item["on_failure"] = n.OnFailure
		}
		if len(n.FallbackOutput) > 0 {
			item["fallback_output"] = n.FallbackOutput
		}
		normNodes[i] = item
	}
	mat := map[string]any{
		"name":  sk.Name,
		"nodes": normNodes,
	}
	if sk.Description != "" {
		mat["description"] = sk.Description
	}
	if sk.TimeoutMS > 0 {
		mat["timeout_ms"] = sk.TimeoutMS
	}
	if len(sk.OutputMapping) > 0 {
		mat["output_mapping"] = sk.OutputMapping
	}
	return mat
}

func (a *Application) authorizeRole(w http.ResponseWriter, r *http.Request, perm authz.Permission) (authz.Principal, bool) {
	if a.Authz == nil {
		return authz.Principal{}, false
	}
	p, err := a.Authz.Authenticate(r)
	if err != nil {
		writeJSON(w, authErrStatus(err), map[string]any{"error": err.Error()})
		return authz.Principal{}, false
	}
	if !authz.HasPermission(p, perm) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
		return p, false
	}
	return p, true
}

func (a *Application) callerPrincipal(r *http.Request) authz.Principal {
	if a.Authz != nil {
		if p, err := a.Authz.Authenticate(r); err == nil {
			return p
		}
	}
	return authz.Principal{ID: "unknown"}
}

func routeErrStatus(err error) int {
	if errors.Is(err, store.ErrRouteConflict) {
		return http.StatusConflict
	}
	return http.StatusBadRequest
}

func authErrStatus(err error) int {
	if errors.Is(err, authz.ErrInvalidToken) {
		return http.StatusForbidden
	}
	return http.StatusUnauthorized
}

func getArtifactFailClosed(st store.Store, contentHash string) (store.ArtifactRecord, bool, error) {
	if ext, ok := st.(interface {
		GetArtifactErr(string) (store.ArtifactRecord, bool, error)
	}); ok {
		return ext.GetArtifactErr(contentHash)
	}
	rec, found := st.GetArtifact(contentHash)
	return rec, found, nil
}

func getRouteFailClosed(st store.Store, aliasURI string) (v1.AliasRoute, bool, error) {
	if ext, ok := st.(interface {
		GetRouteErr(string) (v1.AliasRoute, bool, error)
	}); ok {
		return ext.GetRouteErr(aliasURI)
	}
	rt, found := st.GetRoute(aliasURI)
	return rt, found, nil
}

func rollbackApprovalCAS(st store.Store, expectedStatus string, prev v1.ApprovalRequest) error {
	if ext, ok := st.(store.ApprovalStoreExt); ok {
		return ext.UpdateApprovalCAS(expectedStatus, prev)
	}
	return st.PutApproval(prev)
}

func getApprovalFailClosed(st store.Store, id string) (v1.ApprovalRequest, bool, error) {
	if ext, ok := st.(store.ApprovalStoreExt); ok {
		return ext.GetApprovalErr(id)
	}
	ap, found := st.GetApproval(id)
	return ap, found, nil
}

func listApprovalsFailClosed(st store.Store) ([]v1.ApprovalRequest, error) {
	if ext, ok := st.(store.ApprovalStoreExt); ok {
		return ext.ListApprovalsErr()
	}
	return st.ListApprovals(), nil
}

func updateApprovalPendingCAS(st store.Store, ap v1.ApprovalRequest) error {
	if ext, ok := st.(store.ApprovalStoreExt); ok {
		return ext.UpdateApprovalCAS("pending", ap)
	}
	return st.PutApproval(ap)
}

func hasOtherPendingApproval(st store.Store, targetHash, excludeID string) (bool, error) {
	if st == nil || targetHash == "" {
		return false, nil
	}
	approvals, err := listApprovalsFailClosed(st)
	if err != nil {
		// Fail-Closed：读取审批列表失败时阻断上线
		return true, err
	}
	for _, ap := range approvals {
		if ap.ID == excludeID {
			continue
		}
		// 同时拦截 pending 和 rejected 阻断工单，防止拒审后被另一角色绕过 D5 上线
		if ap.TargetHash == targetHash && (ap.Status == "pending" || ap.Status == "rejected") &&
			(ap.Action == "approve_security_manifest" || ap.Action == "promote_write_tool") {
			return true, nil
		}
	}
	return false, nil
}

func (a *Application) wrapMCPAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(a.wrapMCPAuthFunc(next.ServeHTTP))
}

func (a *Application) wrapMCPAuthFunc(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.Authz != nil && a.Authz.Enabled() {
			p, err := a.Authz.Authenticate(r)
			if err != nil {
				writeJSON(w, authErrStatus(err), map[string]any{"error": err.Error()})
				return
			}
			if !authz.HasPermission(p, authz.PermRouteRead) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": authz.ErrForbidden.Error()})
				return
			}
			r = r.WithContext(authz.WithPrincipal(r.Context(), p))
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
