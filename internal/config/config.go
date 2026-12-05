package config

import "github.com/evoregistry/evoregistry/internal/telemetry"

// Config 定义单二进制多模式启动参数。
type Config struct {
	Mode          string
	ListenAddr    string
	WALPath       string
	EnableConsole bool
	Telemetry     telemetry.Config
}

// DefaultDevConfig 返回模式 A (--dev) 零外部依赖本地研发默认配置。
func DefaultDevConfig() Config {
	return Config{
		Mode:          "dev",
		ListenAddr:    "127.0.0.1:8080",
		WALPath:       "",
		EnableConsole: true,
		Telemetry:     telemetry.DefaultConfig(),
	}
}
