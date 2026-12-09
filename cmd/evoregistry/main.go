package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/evoregistry/evoregistry/internal/app"
	"github.com/evoregistry/evoregistry/internal/config"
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
	case "server":
		runServer(os.Args[2:])
	case "mcp-stdio":
		runMCPStdio(os.Args[2:])
	case "core", "runtime", "gateway", "sandbox", "telemetry", "worker":
		runSplitComponentPlaceholder(cmd, os.Args[2:])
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
	executorMode       *string
	containerEngine    *string
	containerNetwork   *string
	containerProxyHost *string
	egressAddr         *string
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
		webhookSecret:      fs.String("webhook-secret", "", "Webhook 事件总线 HMAC-SHA256 签名密钥"),
		adminToken:         fs.String("admin-token", "", "可选控制面写接口 Bearer 鉴权令牌"),
		executorMode:       fs.String("executor", "mock", "工具执行驱动模式：mock（演示模拟）、subprocess（Tier 0 子进程）或 container（Tier 1 容器沙盒）"),
		containerEngine:    fs.String("container-engine", "auto", "Tier 1 容器引擎：auto | docker | podman"),
		containerNetwork:   fs.String("container-network", "", "Tier 1 容器隔离网络名称（留空使用引擎默认网络，无白名单自动强制 --network=none）"),
		containerProxyHost: fs.String("container-proxy-host", "", "容器内部访问宿主机 Egress Proxy 的主机名（默认 docker=host.docker.internal, podman=host.containers.internal）"),
		egressAddr:         fs.String("egress-addr", "127.0.0.1:0", "透明出向代理监听地址（subprocess/container 模式自动启用）"),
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
	if setFlags["egress-addr"] {
		cfg.EgressProxyAddr = *rf.egressAddr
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

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           application.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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
			slog.Error("HTTP 服务异常退出", "error", err)
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = application.Close(shutdownCtx)
			cancel()
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	_ = application.Close(shutdownCtx)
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
		fmt.Fprintf(os.Stderr, "mcp-stdio error: %v\n", err)
		os.Exit(1)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = application.Close(shutdownCtx)
	cancel()
}

func runSplitComponentPlaceholder(component string, args []string) {
	fs := flag.NewFlagSet(component, flag.ExitOnError)
	targetCore := fs.String("target-core", "http://127.0.0.1:8080", "控制面 Core 地址")
	addr := fs.String("addr", ":8080", "服务监听地址")
	_ = fs.Parse(args)

	fmt.Printf("EvoRegistry 组件 [%s] 微服务拆分入口已就绪 (target-core=%s, addr=%s)\n", component, *targetCore, *addr)
	fmt.Println("提示：MVP 本地调试请使用 `evoregistry server --dev` 一键启动全组件闭环；生产独立拆分网络传输层将在 M2/M3 对接 NATS/HTTP Webhook。")
}

func printUsage() {
	fmt.Println(`EvoRegistry (智体工具舱) v4.0 — AI 原生多智能体工具资产账本与有界自愈中心

用法:
  evoregistry <command> [flags]

可用子命令:
  server --dev [--addr 127.0.0.1:8080] [--executor mock|subprocess|container] [--llm-provider deterministic_local|openai|anthropic]
                                         模式 A：单进程拉起四平面全组件与内嵌可视化控制台
  mcp-stdio [--executor mock|subprocess|container] [--llm-provider deterministic_local|openai|anthropic]
                                         以标准 MCP Stdio JSON-RPC 模式启动（可直接挂载至 Agent）
  core | runtime | gateway | sandbox | telemetry | worker
                                         模式 B：生产微服务拆分入口（同一二进制按职责独立部署）
  version                                打印构建版本信息`)
}
