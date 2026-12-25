package config

import (
	"github.com/evoregistry/evoregistry/internal/authz"
	"github.com/evoregistry/evoregistry/internal/darwin"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/policy"
	"github.com/evoregistry/evoregistry/internal/telemetry"
)

// Config 定义单二进制多模式启动参数。
type Config struct {
	Mode                   string
	NodeID                 string
	ListenAddr             string
	StorageDriver          string // "memory_wal" | "embedded" | "postgres"
	StorageDSN             string
	WALPath                string
	DataDir                string
	EmbeddedAutoCompactOps int
	EmbeddedDisableFsync   bool
	EventBusDriver         string // "memory" | "nats" | "nats_jetstream" | "webhook"
	EventBusURL            string
	EventBusStream         string
	EventBusSubjectPrefix  string
	EventBusQueueGroup     string
	EventBusWebhookURLs    []string
	EventBusWebhookSecret  string
	EnableConsole          bool
	ExecutorMode        string // "mock" | "subprocess" | "container" | "microvm"
	ContainerEngine     string // "auto" | "docker" | "podman"
	ContainerNetwork    string
	ContainerProxyHost  string
	MicroVMBackend      string // "auto" | "firecracker" | "wasmtime"
	FirecrackerKernel   string
	FirecrackerRootfs   string
	FirecrackerSnapshot string
	FirecrackerMemFile  string
	FirecrackerTap      string
	MicroVMProxyHost    string
	WasmtimeBinary      string
	WasmPythonModule    string
	WasmNodeModule      string
	EnableEgressProxy   bool
	EgressProxyAddr    string
	AllowedFSRoots     []string // 可选宿主机全局文件系统白名单根路径（如 /srv/work:ro 或 C:\Users\demo\Desktop:rw）
	LLMProvider         string // "deterministic_local" | "openai" | "openai_compatible" | "anthropic"
	LLMModel            string
	LLMBaseURL          string
	DarwinLockDriver    string // "memory" | "postgres" | "redis"
	DarwinRedisAddrs    []string
	DarwinRedisPassword string
	DarwinBudget        darwin.BudgetConfig
	AdminToken            string            // 可选控制面写接口 Bearer 鉴权令牌（非 --dev 模式推荐配置）
	RBACPrincipals        []authz.Principal // 可选多租户 RBAC 身份主体列表（与 AdminToken 兼容共存）
	AuditLogPath          string            // 可选防篡改哈希链审计日志 JSONL 文件路径
	PolicyRules           []policy.Rule
	PolicyLiveDelivery    bool   // 是否启用模式 C BYO Webhook 真实 HTTP 出向投递（默认 false）
	PolicyWebhookSecret   string // 策略引擎双向 Webhook HMAC-SHA256 签名密钥
	PolicyCallbackBaseURL string // 异步策略回调接收基准 URL（如 https://registry.example.com/v1/policy/callback）
	PolicyAllowPrivateIPs bool   // 是否允许策略 Webhook 访问私网/内网 IP（默认 false，启用 SSRF 防护）
	OTelServiceName       string // OpenTelemetry 服务名（默认 evoregistry）
	OTelTracesEndpoint    string // OTLP/HTTP JSON Traces 导出端点
	OTelMetricsEndpoint   string // OTLP/HTTP JSON Metrics 导出端点
	OTelFlushIntervalSec  int    // OTLP 批量刷出周期（秒，默认 15）
	Telemetry             telemetry.Config
	Outbox             ledger.OutboxRelayConfig
}

// DefaultDevConfig 返回模式 A (--dev) 零外部依赖本地研发默认配置。
func DefaultDevConfig() Config {
	return Config{
		Mode:              "dev",
		ListenAddr:        "127.0.0.1:8080",
		StorageDriver:     "memory_wal",
		WALPath:           "",
		EventBusDriver:    "memory",
		EventBusStream:    "EVOREGISTRY_EVENTS",
		EnableConsole:     true,
		ExecutorMode:      "mock",
		ContainerEngine:   "auto",
		MicroVMBackend:    "auto",
		EnableEgressProxy: false,
		EgressProxyAddr:   "127.0.0.1:0",
		LLMProvider:       "deterministic_local",
		DarwinLockDriver:  "memory",
		Telemetry:         telemetry.DefaultConfig(),
		Outbox:            ledger.DefaultOutboxRelayConfig(),
	}
}
