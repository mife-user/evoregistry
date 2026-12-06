package config

import (
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/policy"
	"github.com/evoregistry/evoregistry/internal/telemetry"
)

// Config 定义单二进制多模式启动参数。
type Config struct {
	Mode                   string
	ListenAddr             string
	StorageDriver          string // "memory_wal" | "embedded"
	StorageDSN             string
	WALPath                string
	DataDir                string
	EmbeddedAutoCompactOps int
	EmbeddedDisableFsync   bool
	EnableConsole          bool
	ExecutorMode       string // "mock" | "subprocess" | "container"
	ContainerEngine    string // "auto" | "docker" | "podman"
	ContainerNetwork   string
	ContainerProxyHost string
	EnableEgressProxy  bool
	EgressProxyAddr    string
	LLMProvider        string // "deterministic_local" | "openai" | "openai_compatible" | "anthropic"
	LLMModel           string
	LLMBaseURL         string
	AdminToken         string // 可选控制面写接口 Bearer 鉴权令牌（非 --dev 模式推荐配置）
	PolicyRules        []policy.Rule
	Telemetry          telemetry.Config
	Outbox             ledger.OutboxRelayConfig
}

// DefaultDevConfig 返回模式 A (--dev) 零外部依赖本地研发默认配置。
func DefaultDevConfig() Config {
	return Config{
		Mode:              "dev",
		ListenAddr:        "127.0.0.1:8080",
		StorageDriver:     "memory_wal",
		WALPath:           "",
		EnableConsole:     true,
		ExecutorMode:      "mock",
		ContainerEngine:   "auto",
		EnableEgressProxy: false,
		EgressProxyAddr:   "127.0.0.1:0",
		LLMProvider:       "deterministic_local",
		Telemetry:         telemetry.DefaultConfig(),
		Outbox:            ledger.DefaultOutboxRelayConfig(),
	}
}
