package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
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

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	configPath := fs.String("config", "", "可选 YAML 配置文件路径（如 configs/config.dev.yaml）")
	policyPath := fs.String("policy", "", "可选 BYO 策略路由 YAML 文件路径（如 configs/registry-policy.example.yaml）")
	devMode := fs.Bool("dev", false, "启动模式 A：单进程 All-in-One 本地研发模式（内置控制台与全组件内存总线）")
	addr := fs.String("addr", "127.0.0.1:8080", "HTTP 控制面与 MCP 监听地址")
	storageDriver := fs.String("storage", "memory_wal", "持久化存储引擎：memory_wal | embedded")
	walPath := fs.String("wal", "", "可选本地 JSONL WAL 持久化路径（留空则纯内存运行）")
	dataDir := fs.String("data-dir", "", "embedded 存储引擎数据目录（默认 ./data/embedded）")
	executorMode := fs.String("executor", "mock", "工具执行驱动模式：mock（演示模拟）、subprocess（Tier 0 子进程）或 container（Tier 1 容器沙盒）")
	containerEngine := fs.String("container-engine", "auto", "Tier 1 容器引擎：auto | docker | podman")
	containerNetwork := fs.String("container-network", "", "Tier 1 容器隔离网络名称（留空使用引擎默认网络，无白名单自动强制 --network=none）")
	containerProxyHost := fs.String("container-proxy-host", "", "容器内部访问宿主机 Egress Proxy 的主机名（默认 docker=host.docker.internal, podman=host.containers.internal）")
	egressAddr := fs.String("egress-addr", "127.0.0.1:0", "透明出向代理监听地址（subprocess/container 模式自动启用）")
	llmProvider := fs.String("llm-provider", "deterministic_local", "Darwin 修复模型提供方：deterministic_local | openai | openai_compatible | anthropic")
	llmModel := fs.String("llm-model", "", "Darwin 修复使用的模型名称（留空使用对应提供方默认模型）")
	llmBaseURL := fs.String("llm-base-url", "", "Darwin OpenAI 兼容或 Anthropic 自定义 API BaseURL")
	_ = fs.Parse(args)

	cfg := config.DefaultDevConfig()
	if *configPath != "" {
		loaded, err := config.LoadConfigFile(*configPath)
		if err != nil {
			slog.Error("加载 YAML 配置文件失败", "path", *configPath, "error", err)
			os.Exit(1)
		}
		cfg = loaded
	}
	if *policyPath != "" {
		rules, err := config.LoadPolicyFile(*policyPath)
		if err != nil {
			slog.Error("加载 YAML 策略文件失败", "path", *policyPath, "error", err)
			os.Exit(1)
		}
		cfg.PolicyRules = rules
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if *configPath == "" && !*devMode {
		cfg.Mode = "standalone"
	} else if setFlags["dev"] && *devMode {
		cfg.Mode = "dev"
	}
	if setFlags["addr"] || *configPath == "" {
		cfg.ListenAddr = *addr
	}
	if setFlags["storage"] {
		cfg.StorageDriver = *storageDriver
	}
	if setFlags["wal"] {
		cfg.WALPath = *walPath
	}
	if setFlags["data-dir"] {
		cfg.DataDir = *dataDir
	}
	if setFlags["executor"] {
		cfg.ExecutorMode = *executorMode
	}
	if setFlags["container-engine"] {
		cfg.ContainerEngine = *containerEngine
	}
	if setFlags["container-network"] {
		cfg.ContainerNetwork = *containerNetwork
	}
	if setFlags["container-proxy-host"] {
		cfg.ContainerProxyHost = *containerProxyHost
	}
	if setFlags["egress-addr"] {
		cfg.EgressProxyAddr = *egressAddr
	}
	if setFlags["llm-provider"] {
		cfg.LLMProvider = *llmProvider
	}
	if setFlags["llm-model"] {
		cfg.LLMModel = *llmModel
	}
	if setFlags["llm-base-url"] {
		cfg.LLMBaseURL = *llmBaseURL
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
	executorMode := fs.String("executor", "mock", "工具执行驱动模式：mock | subprocess | container")
	containerEngine := fs.String("container-engine", "auto", "Tier 1 容器引擎：auto | docker | podman")
	containerNetwork := fs.String("container-network", "", "Tier 1 容器隔离网络名称")
	containerProxyHost := fs.String("container-proxy-host", "", "容器访问宿主机 Egress Proxy 主机名")
	egressAddr := fs.String("egress-addr", "127.0.0.1:0", "透明出向代理监听地址（Linux 容器网桥访问可设为 0.0.0.0:0）")
	llmProvider := fs.String("llm-provider", "deterministic_local", "Darwin 修复模型提供方：deterministic_local | openai | openai_compatible | anthropic")
	llmModel := fs.String("llm-model", "", "Darwin 修复使用的模型名称")
	llmBaseURL := fs.String("llm-base-url", "", "Darwin OpenAI 兼容或 Anthropic 自定义 API BaseURL")
	_ = fs.Parse(args)

	cfg := config.DefaultDevConfig()
	if *executorMode != "" {
		cfg.ExecutorMode = *executorMode
	}
	if *containerEngine != "" {
		cfg.ContainerEngine = *containerEngine
	}
	cfg.ContainerNetwork = *containerNetwork
	cfg.ContainerProxyHost = *containerProxyHost
	if *egressAddr != "" {
		cfg.EgressProxyAddr = *egressAddr
	}
	if *llmProvider != "" {
		cfg.LLMProvider = *llmProvider
	}
	cfg.LLMModel = *llmModel
	cfg.LLMBaseURL = *llmBaseURL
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
