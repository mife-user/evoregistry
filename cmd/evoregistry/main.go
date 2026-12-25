package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/evoregistry/evoregistry/internal/app"
	"github.com/evoregistry/evoregistry/internal/cluster"
	"github.com/evoregistry/evoregistry/internal/config"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/runtime"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	cmd := os.Args[1]
	switch cmd {
	case "-h", "--help", "help":
		printUsage()
	case "version":
		fmt.Printf("evoregistry %s\n", app.Version)
	case "healthcheck":
		runHealthcheck(os.Args[2:])
	case "server":
		runServer(os.Args[2:])
	case "mcp-stdio":
		runMCPStdio(os.Args[2:])
	case "core", "runtime", "gateway", "sandbox", "telemetry", "worker":
		runSplitComponent(cmd, os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

type runtimeFlagSet struct {
	configPath         *string
	policyPath         *string
	nodeID             *string
	storageDriver      *string
	storageDSN         *string
	walPath            *string
	dataDir            *string
	eventBusDriver     *string
	natsURL            *string
	natsStream         *string
	webhookEndpoints   *string
	webhookSecret      *string
	adminToken         *string
	executorMode        *string
	containerEngine     *string
	containerNetwork    *string
	containerProxyHost  *string
	microvmBackend      *string
	firecrackerKernel   *string
	firecrackerRootfs   *string
	firecrackerSnapshot *string
	firecrackerMemFile  *string
	firecrackerTap      *string
	microvmProxyHost    *string
	wasmtimeBin         *string
	wasmPythonModule    *string
	wasmNodeModule      *string
	egressAddr          *string
	allowedFSRoots      *string
	llmProvider        *string
	llmModel           *string
	llmBaseURL         *string
}

func registerRuntimeFlags(fs *flag.FlagSet) *runtimeFlagSet {
	return &runtimeFlagSet{
		configPath:         fs.String("config", "", "可选 YAML 配置文件路径（如 configs/config.dev.yaml）"),
		policyPath:         fs.String("policy", "", "可选 BYO 策略路由 YAML 文件路径（如 configs/registry-policy.example.yaml）"),
		nodeID:             fs.String("node-id", "", "可选节点唯一标识（多副本部署防事件回环）"),
		storageDriver:      fs.String("storage", "memory_wal", "持久化存储引擎：memory_wal | embedded | postgres"),
		storageDSN:         fs.String("dsn", "", "PostgreSQL 连接 DSN（storage=postgres 时必填）"),
		walPath:            fs.String("wal", "", "可选本地 JSONL WAL 持久化路径（留空则纯内存运行）"),
		dataDir:            fs.String("data-dir", "", "embedded 存储引擎数据目录（默认 ./data/embedded）"),
		eventBusDriver:     fs.String("event-bus", "memory", "事件总线驱动：memory | nats | nats_jetstream | webhook"),
		natsURL:            fs.String("nats-url", "", "NATS 服务地址（如 nats://127.0.0.1:4222）"),
		natsStream:         fs.String("nats-stream", "EVOREGISTRY_EVENTS", "NATS JetStream 流名称"),
		webhookEndpoints:   fs.String("webhook-endpoints", "", "逗号分隔的远端 Webhook 事件接收端点 URL"),
		webhookSecret:      fs.String("webhook-secret", "", "Webhook 事件总线 HMAC-SHA256 签名密钥（推荐优先使用环境变量 EVOREGISTRY_WEBHOOK_SECRET 避免 cmdline 泄露）"),
		adminToken:         fs.String("admin-token", "", "控制面写接口 Bearer 鉴权令牌（推荐优先使用环境变量 EVOREGISTRY_ADMIN_TOKEN 避免 cmdline 泄露）"),
		executorMode:        fs.String("executor", "mock", "工具执行驱动模式：mock（演示模拟）、subprocess（Tier 0 子进程）、container（Tier 1 容器沙盒）或 microvm（Tier 2 Firecracker/Wasmtime 沙盒）"),
		containerEngine:     fs.String("container-engine", "auto", "Tier 1 容器引擎：auto | docker | podman"),
		containerNetwork:    fs.String("container-network", "", "Tier 1 容器隔离网络名称（留空使用引擎默认网络，无白名单自动强制 --network=none）"),
		containerProxyHost:  fs.String("container-proxy-host", "", "容器内部访问宿主机 Egress Proxy 的主机名（默认 docker=host.docker.internal, podman=host.containers.internal）"),
		microvmBackend:      fs.String("microvm-backend", "auto", "Tier 2 微虚拟机后端：auto | firecracker | wasmtime"),
		firecrackerKernel:   fs.String("firecracker-kernel", "", "Firecracker Linux 内核镜像路径"),
		firecrackerRootfs:   fs.String("firecracker-rootfs", "", "Firecracker 只读 rootfs 镜像路径"),
		firecrackerSnapshot: fs.String("firecracker-snapshot", "", "Firecracker 温快照状态文件路径（用于 <500ms 极速恢复）"),
		firecrackerMemFile:  fs.String("firecracker-memfile", "", "Firecracker 温快照内存文件路径"),
		firecrackerTap:      fs.String("firecracker-tap", "", "Firecracker 受控出向 TAP 网络设备名"),
		microvmProxyHost:    fs.String("microvm-proxy-host", "", "MicroVM 内部访问宿主机 Egress Proxy 的主机名或 IP"),
		wasmtimeBin:         fs.String("wasmtime-bin", "", "Wasmtime CLI 可执行文件路径（默认查找 PATH 中的 wasmtime）"),
		wasmPythonModule:    fs.String("wasm-python-module", "", "Wasmtime Python WASI 运行时 .wasm 模块路径"),
		wasmNodeModule:      fs.String("wasm-node-module", "", "Wasmtime Node/JS WASI 运行时 .wasm 模块路径"),
		egressAddr:          fs.String("egress-addr", "127.0.0.1:0", "透明出向代理监听地址（subprocess/container/microvm 模式自动启用）"),
		allowedFSRoots:      fs.String("allowed-fs-roots", "", "可选宿主机全局文件系统白名单根路径（逗号分隔，支持末尾 :ro 或 :rw，如 C:\\Users\\demo\\Desktop:rw）"),
		llmProvider:        fs.String("llm-provider", "deterministic_local", "Darwin 修复模型提供方：deterministic_local | openai | openai_compatible | anthropic"),
		llmModel:           fs.String("llm-model", "", "Darwin 修复使用的模型名称（留空使用对应提供方默认模型）"),
		llmBaseURL:         fs.String("llm-base-url", "", "Darwin OpenAI 兼容或 Anthropic 自定义 API BaseURL"),
	}
}

func resolveConfigFromFlags(fs *flag.FlagSet, rf *runtimeFlagSet) (config.Config, map[string]bool, error) {
	cfg := config.DefaultDevConfig()
	if *rf.configPath != "" {
		loaded, err := config.LoadConfigFile(*rf.configPath)
		if err != nil {
			return config.Config{}, nil, fmt.Errorf("load config %q: %w", *rf.configPath, err)
		}
		cfg = loaded
	}
	if *rf.policyPath != "" {
		rules, err := config.LoadPolicyFile(*rf.policyPath)
		if err != nil {
			return config.Config{}, nil, fmt.Errorf("load policy %q: %w", *rf.policyPath, err)
		}
		cfg.PolicyRules = rules
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if setFlags["node-id"] {
		cfg.NodeID = *rf.nodeID
	}
	if setFlags["storage"] {
		cfg.StorageDriver = *rf.storageDriver
	}
	if setFlags["dsn"] {
		cfg.StorageDSN = *rf.storageDSN
	}
	if setFlags["wal"] {
		cfg.WALPath = *rf.walPath
	}
	if setFlags["data-dir"] {
		cfg.DataDir = *rf.dataDir
	}
	if setFlags["event-bus"] {
		cfg.EventBusDriver = *rf.eventBusDriver
	}
	if setFlags["nats-url"] {
		cfg.EventBusURL = *rf.natsURL
	}
	if setFlags["nats-stream"] {
		cfg.EventBusStream = *rf.natsStream
	}
	if setFlags["webhook-endpoints"] {
		cfg.EventBusWebhookURLs = nil
		for _, part := range strings.Split(*rf.webhookEndpoints, ",") {
			if p := strings.TrimSpace(part); p != "" {
				cfg.EventBusWebhookURLs = append(cfg.EventBusWebhookURLs, p)
			}
		}
	}
	if setFlags["webhook-secret"] {
		cfg.EventBusWebhookSecret = *rf.webhookSecret
	}
	if setFlags["admin-token"] {
		cfg.AdminToken = *rf.adminToken
	}
	if setFlags["executor"] {
		cfg.ExecutorMode = *rf.executorMode
	}
	if setFlags["container-engine"] {
		cfg.ContainerEngine = *rf.containerEngine
	}
	if setFlags["container-network"] {
		cfg.ContainerNetwork = *rf.containerNetwork
	}
	if setFlags["container-proxy-host"] {
		cfg.ContainerProxyHost = *rf.containerProxyHost
	}
	if setFlags["microvm-backend"] {
		cfg.MicroVMBackend = *rf.microvmBackend
	}
	if setFlags["firecracker-kernel"] {
		cfg.FirecrackerKernel = *rf.firecrackerKernel
	}
	if setFlags["firecracker-rootfs"] {
		cfg.FirecrackerRootfs = *rf.firecrackerRootfs
	}
	if setFlags["firecracker-snapshot"] {
		cfg.FirecrackerSnapshot = *rf.firecrackerSnapshot
	}
	if setFlags["firecracker-memfile"] {
		cfg.FirecrackerMemFile = *rf.firecrackerMemFile
	}
	if setFlags["firecracker-tap"] {
		cfg.FirecrackerTap = *rf.firecrackerTap
	}
	if setFlags["microvm-proxy-host"] {
		cfg.MicroVMProxyHost = *rf.microvmProxyHost
	}
	if setFlags["wasmtime-bin"] {
		cfg.WasmtimeBinary = *rf.wasmtimeBin
	}
	if setFlags["wasm-python-module"] {
		cfg.WasmPythonModule = *rf.wasmPythonModule
	}
	if setFlags["wasm-node-module"] {
		cfg.WasmNodeModule = *rf.wasmNodeModule
	}
	if setFlags["egress-addr"] {
		cfg.EgressProxyAddr = *rf.egressAddr
	}
	if setFlags["allowed-fs-roots"] {
		cfg.AllowedFSRoots = nil
		for _, part := range strings.Split(*rf.allowedFSRoots, ",") {
			if p := strings.TrimSpace(part); p != "" {
				cfg.AllowedFSRoots = append(cfg.AllowedFSRoots, p)
			}
		}
	} else if len(cfg.AllowedFSRoots) == 0 {
		if envRoots := strings.TrimSpace(os.Getenv("EVOREGISTRY_ALLOWED_FS_ROOTS")); envRoots != "" {
			for _, part := range strings.Split(envRoots, ",") {
				if p := strings.TrimSpace(part); p != "" {
					cfg.AllowedFSRoots = append(cfg.AllowedFSRoots, p)
				}
			}
		}
	}
	if setFlags["llm-provider"] {
		cfg.LLMProvider = *rf.llmProvider
	}
	if setFlags["llm-model"] {
		cfg.LLMModel = *rf.llmModel
	}
	if setFlags["llm-base-url"] {
		cfg.LLMBaseURL = *rf.llmBaseURL
	}
	if !setFlags["admin-token"] && strings.TrimSpace(cfg.AdminToken) == "" {
		cfg.AdminToken = strings.TrimSpace(os.Getenv("EVOREGISTRY_ADMIN_TOKEN"))
	}
	if !setFlags["webhook-secret"] && strings.TrimSpace(cfg.EventBusWebhookSecret) == "" {
		cfg.EventBusWebhookSecret = strings.TrimSpace(os.Getenv("EVOREGISTRY_WEBHOOK_SECRET"))
	}
	return cfg, setFlags, nil
}

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	rf := registerRuntimeFlags(fs)
	devMode := fs.Bool("dev", false, "启动模式 A：单进程 All-in-One 本地研发模式（内置控制台与全组件内存总线）")
	addr := fs.String("addr", "127.0.0.1:8080", "HTTP 控制面与 MCP 监听地址")
	_ = fs.Parse(args)

	cfg, setFlags, err := resolveConfigFromFlags(fs, rf)
	if err != nil {
		slog.Error("加载配置失败", "error", err)
		os.Exit(1)
	}
	if *rf.configPath == "" && !*devMode {
		cfg.Mode = "standalone"
	} else if setFlags["dev"] && *devMode {
		cfg.Mode = "dev"
	}
	if setFlags["addr"] || *rf.configPath == "" {
		cfg.ListenAddr = *addr
	}

	application, err := app.NewAllInOne(cfg)
	if err != nil {
		slog.Error("初始化 EvoRegistry 失败", "error", err)
		os.Exit(1)
	}

	if application.MCP != nil {
		if isLoopbackListenAddr(cfg.ListenAddr) {
			application.MCP.SetAllowedHosts([]string{"127.0.0.1", "localhost", "[::1]"})
		}
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           withNonSSEWriteTimeout(application.Handler(), 60*time.Second),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1 MiB
		// 不设置全局 WriteTimeout，避免切断 /mcp 与 /mcp/sse 长连接 SSE 流；非 SSE 路由由中间件施加写超时。
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	listenErrCh := make(chan error, 1)
	go func() {
		slog.Info("EvoRegistry 服务已启动",
			"mode", cfg.Mode,
			"executor_mode", cfg.ExecutorMode,
			"llm_provider", cfg.LLMProvider,
			"version", app.Version,
			"console_url", "http://"+cfg.ListenAddr+"/",
			"mcp_endpoint", "http://"+cfg.ListenAddr+"/mcp",
		)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			listenErrCh <- err
		}
	}()

	exitCode := 0
	select {
	case <-ctx.Done():
	case err := <-listenErrCh:
		slog.Error("HTTP 服务异常退出", "error", err)
		exitCode = 1
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Warn("HTTP 服务优雅关闭失败", "error", err)
	}
	if err := application.Close(shutdownCtx); err != nil {
		slog.Warn("应用资源关闭失败", "error", err)
	}
	if exitCode != 0 {
		stop()
		os.Exit(exitCode)
	}
	slog.Info("EvoRegistry 已安全退出")
}

func runMCPStdio(args []string) {
	fs := flag.NewFlagSet("mcp-stdio", flag.ExitOnError)
	rf := registerRuntimeFlags(fs)
	_ = fs.Parse(args)

	cfg, _, err := resolveConfigFromFlags(fs, rf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	application, err := app.NewAllInOne(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init error: %v\n", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := application.MCP.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = application.Close(shutdownCtx)
		cancel()
		stop()
		fmt.Fprintf(os.Stderr, "mcp-stdio error: %v\n", err)
		os.Exit(1)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = application.Close(shutdownCtx)
	cancel()
}

type splitService interface {
	Handler() http.Handler
	Close(context.Context) error
}

func runSplitComponent(component string, args []string) {
	fs := flag.NewFlagSet(component, flag.ExitOnError)
	rf := registerRuntimeFlags(fs)
	addr := fs.String("addr", ":8080", "服务监听地址")
	targetCore := fs.String("target-core", "http://127.0.0.1:8080", "控制面 Core 服务地址")
	advertiseURL := fs.String("advertise-url", "", "当前微服务对外暴露的完整 Webhook 回调地址（如 http://gateway:8080/v1/events/ingest）")
	runtimeURL := fs.String("runtime-url", "", "Core 委托远程 Runtime 服务地址（如 http://runtime-pool:8080）")
	telemetryURL := fs.String("telemetry-url", "", "Core 上报远程 Telemetry 服务地址（如 http://telemetry:8080）")
	allowedSubscribeHosts := fs.String("allowed-subscribe-hosts", "", "Core 允许动态 Webhook 订阅的逗号分隔主机名或后缀白名单")
	allowPrivateSubscribe := fs.Bool("allow-private-subscribe", false, "允许 Core 接受私网集群内部主机（须命中 --allowed-subscribe-hosts，始终拦截链路本地/云元数据）")
	internalToken := fs.String("internal-token", os.Getenv("EVOREGISTRY_INTERNAL_TOKEN"), "集群微服务间内部 RPC Bearer Token")
	allowInsecure := fs.Bool("allow-insecure-no-auth", false, "仅限本地调试：允许内部 RPC 与入站 Webhook 在未配置令牌时运行")
	driver := fs.String("driver", "", "Sandbox 驱动模式（mock | subprocess | container | microvm | firecracker | wasmtime）")
	maxAttempts := fs.Int("max-attempts", 3, "Darwin Worker 最大有界自愈尝试次数")
	redactPII := fs.Bool("redact-pii", true, "Telemetry 是否开启 PII/凭证递归脱敏")
	seedDemo := fs.Bool("seed-demo", true, "Core 空库启动时是否写入示例财务查询工具")
	_ = fs.Parse(args)

	trimmedInternalToken := strings.TrimSpace(*internalToken)
	if trimmedInternalToken == "" && !*allowInsecure {
		slog.Error("微服务模式默认 Fail-Closed：必须设置 --internal-token / EVOREGISTRY_INTERNAL_TOKEN（本地调试可传 --allow-insecure-no-auth）", "component", component)
		os.Exit(1)
	}

	var parsedAllowedHosts []string
	for _, part := range strings.Split(*allowedSubscribeHosts, ",") {
		if h := strings.TrimSpace(part); h != "" {
			parsedAllowedHosts = append(parsedAllowedHosts, h)
		}
	}

	cfg, _, err := resolveConfigFromFlags(fs, rf)
	if err != nil {
		slog.Error("加载微服务配置失败", "component", component, "error", err)
		os.Exit(1)
	}
	if *rf.configPath == "" {
		cfg.Mode = "production"
	}

	var sharedBus events.EventBus
	ebDrv := strings.ToLower(strings.TrimSpace(cfg.EventBusDriver))
	if ebDrv == "nats" || ebDrv == "nats_jetstream" {
		sharedBus, err = events.NewNATSBus(events.NATSConfig{
			URL:           cfg.EventBusURL,
			Stream:        cfg.EventBusStream,
			SubjectPrefix: cfg.EventBusSubjectPrefix,
			QueueGroup:    component,
			UseJetStream:  ebDrv == "nats_jetstream",
			EnsureStream:  ebDrv == "nats_jetstream" && component == "core",
		})
		if err != nil {
			slog.Error("连接 NATS 事件总线失败", "component", component, "error", err)
			os.Exit(1)
		}
	}

	compCfg := cluster.ComponentServiceConfig{
		TargetCore:          *targetCore,
		AdvertiseURL:        *advertiseURL,
		InternalToken:       trimmedInternalToken,
		WebhookSecret:       cfg.EventBusWebhookSecret,
		AllowInsecureNoAuth: *allowInsecure,
		AllowedFSRoots:      cfg.AllowedFSRoots,
		NodeID:              cfg.NodeID,
		Bus:                 sharedBus,
	}

	var svc splitService
	switch component {
	case "core":
		svc, err = cluster.NewCoreService(cluster.CoreServiceConfig{
			Config:                cfg,
			ServiceVersion:        app.Version,
			InternalToken:         trimmedInternalToken,
			WebhookSecret:         cfg.EventBusWebhookSecret,
			AllowInsecureNoAuth:   *allowInsecure,
			AllowPrivateSubscribe: *allowPrivateSubscribe,
			AllowedSubscribeHosts: parsedAllowedHosts,
			RuntimeURL:            *runtimeURL,
			TelemetryURL:          *telemetryURL,
			SeedDemo:              *seedDemo,
			Bus:                   sharedBus,
		})
	case "runtime":
		svc, err = cluster.NewRuntimeService(cluster.RuntimeServiceConfig{
			Mode:             cfg.Mode,
			CoreURL:          *targetCore,
			ExecutorMode:     cfg.ExecutorMode,
			ContainerEngine:  cfg.ContainerEngine,
			ContainerNetwork: cfg.ContainerNetwork,
			ProxyHost:        cfg.ContainerProxyHost,
			MicroVM: runtime.MicroVMConfig{
				Backend:          cfg.MicroVMBackend,
				KernelImagePath:  cfg.FirecrackerKernel,
				RootfsPath:       cfg.FirecrackerRootfs,
				SnapshotPath:     cfg.FirecrackerSnapshot,
				MemFilePath:      cfg.FirecrackerMemFile,
				TapDevice:        cfg.FirecrackerTap,
				ProxyHost:        cfg.MicroVMProxyHost,
				WasmtimeBinary:   cfg.WasmtimeBinary,
				WasmPythonModule: cfg.WasmPythonModule,
				WasmNodeModule:   cfg.WasmNodeModule,
			},
			EgressProxyAddr:     cfg.EgressProxyAddr,
			AllowedFSRoots:      cfg.AllowedFSRoots,
			InternalToken:       trimmedInternalToken,
			AllowInsecureNoAuth: *allowInsecure,
		})
	case "gateway":
		svc, err = cluster.NewGatewayService(compCfg)
	case "sandbox":
		drv := strings.TrimSpace(*driver)
		if drv == "" {
			drv = cfg.ExecutorMode
		}
		svc, err = cluster.NewSandboxService(cluster.SandboxServiceConfig{
			ComponentServiceConfig: compCfg,
			Mode:                   cfg.Mode,
			EgressProxyAddr:        cfg.EgressProxyAddr,
			AllowedFSRoots:         cfg.AllowedFSRoots,
			DriverName:             drv,
			Container: runtime.ContainerConfig{
				Engine:                 cfg.ContainerEngine,
				NetworkName:            cfg.ContainerNetwork,
				RequireIsolatedNetwork: !strings.EqualFold(strings.TrimSpace(cfg.Mode), "dev"),
				ProxyHost:              cfg.ContainerProxyHost,
			},
			MicroVM: runtime.MicroVMConfig{
				Backend:          cfg.MicroVMBackend,
				KernelImagePath:  cfg.FirecrackerKernel,
				RootfsPath:       cfg.FirecrackerRootfs,
				SnapshotPath:     cfg.FirecrackerSnapshot,
				MemFilePath:      cfg.FirecrackerMemFile,
				TapDevice:        cfg.FirecrackerTap,
				ProxyHost:        cfg.MicroVMProxyHost,
				WasmtimeBinary:   cfg.WasmtimeBinary,
				WasmPythonModule: cfg.WasmPythonModule,
				WasmNodeModule:   cfg.WasmNodeModule,
			},
		})
	case "telemetry":
		telCfg := cfg.Telemetry
		telCfg.DisablePIIRedaction = !*redactPII
		svc, err = cluster.NewTelemetryService(cluster.TelemetryServiceConfig{
			ComponentServiceConfig: compCfg,
			TelemetryConfig:        telCfg,
		})
	case "worker":
		svc, err = cluster.NewWorkerService(cluster.WorkerServiceConfig{
			ComponentServiceConfig: compCfg,
			LLMProvider:            cfg.LLMProvider,
			LLMModel:               cfg.LLMModel,
			LLMBaseURL:             cfg.LLMBaseURL,
			MaxAttempts:            *maxAttempts,
		})
	}
	if err != nil {
		if closer, ok := sharedBus.(interface{ Close() error }); ok && sharedBus != nil {
			_ = closer.Close()
		}
		slog.Error("初始化微服务失败", "component", component, "error", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           withNonSSEWriteTimeout(svc.Handler(), 60*time.Second),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1 MiB
		// 不设置全局 WriteTimeout，避免切断 /mcp 与 /mcp/sse 长连接 SSE 流；非 SSE 路由由中间件施加写超时。
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	listenErrCh := make(chan error, 1)
	go func() {
		slog.Info("EvoRegistry 微服务已启动", "component", component, "addr", *addr, "target_core", *targetCore)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			listenErrCh <- err
		}
	}()

	exitCode := 0
	select {
	case <-ctx.Done():
	case err := <-listenErrCh:
		slog.Error("微服务 HTTP 异常退出", "component", component, "error", err)
		exitCode = 1
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Warn("微服务 HTTP 优雅关闭失败", "component", component, "error", err)
	}
	if err := svc.Close(shutdownCtx); err != nil {
		slog.Warn("微服务资源关闭失败", "component", component, "error", err)
	}
	if closer, ok := sharedBus.(interface{ Close() error }); ok && sharedBus != nil {
		if err := closer.Close(); err != nil {
			slog.Warn("事件总线关闭失败", "component", component, "error", err)
		}
	}
	if exitCode != 0 {
		stop()
		os.Exit(exitCode)
	}
	slog.Info("EvoRegistry 微服务已安全退出", "component", component)
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func withNonSSEWriteTimeout(next http.Handler, timeout time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		isSSE := p == "/mcp/sse" || (p == "/mcp" && (r.Method == http.MethodGet || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")))
		if !isSSE && timeout > 0 {
			rc := http.NewResponseController(w)
			_ = rc.SetWriteDeadline(time.Now().Add(timeout))
		}
		next.ServeHTTP(w, r)
	})
}

func runHealthcheck(args []string) {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	targetURL := fs.String("url", "http://127.0.0.1:8080/v1/health", "健康检查 HTTP 端点 URL")
	timeout := fs.Duration("timeout", 2*time.Second, "健康检查超时时间")
	_ = fs.Parse(args)

	if err := checkHealth(context.Background(), *targetURL, *timeout); err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		os.Exit(1)
	}
}

func checkHealth(ctx context.Context, targetURL string, timeout time.Duration) error {
	return checkHealthWithClient(ctx, targetURL, timeout, nil)
}

func checkHealthWithClient(ctx context.Context, targetURL string, timeout time.Duration, client *http.Client) error {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, strings.TrimSpace(targetURL), nil)
	if err != nil {
		return err
	}
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status %d from %s", resp.StatusCode, targetURL)
	}
	return nil
}

func printUsage() {
	fmt.Println(`EvoRegistry (智体工具舱) v4.0 — AI 原生多智能体工具资产账本与有界自愈中心

用法:
  evoregistry <command> [flags]

可用子命令:
  server --dev [--addr 127.0.0.1:8080] [--executor mock|subprocess|container|microvm] [--llm-provider deterministic_local|openai|anthropic]
                                         模式 A：单进程拉起四平面全组件与内嵌可视化控制台
  mcp-stdio [--executor mock|subprocess|container|microvm] [--llm-provider deterministic_local|openai|anthropic]
                                         以标准 MCP Stdio JSON-RPC 模式启动（可直接挂载至 Agent）
  core | runtime | gateway | sandbox | telemetry | worker
                                         模式 B：生产微服务拆分入口（同一二进制按职责独立部署）
  healthcheck [--url http://127.0.0.1:8080/v1/health] [--timeout 2s]
                                         容器健康检查子命令（兼容零 Shell Distroless 镜像）
  version                                打印构建版本信息`)
}
