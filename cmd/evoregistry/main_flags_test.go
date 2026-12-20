package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveConfigFromAllRuntimeFlagsAndErrors(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	rf := registerRuntimeFlags(fs)
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg.yaml")
	polPath := filepath.Join(tmp, "pol.yaml")
	if err := os.WriteFile(cfgPath, []byte("mode: dev\nnode_id: n-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(polPath, []byte("pipelines: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--config", cfgPath,
		"--policy", polPath,
		"--node-id", "n-cli",
		"--storage", "embedded",
		"--dsn", "postgres://u:p@h/db",
		"--wal", filepath.Join(tmp, "wal.jsonl"),
		"--data-dir", filepath.Join(tmp, "data"),
		"--event-bus", "webhook",
		"--nats-url", "nats://127.0.0.1:4222",
		"--nats-stream", "EVO_TEST",
		"--webhook-endpoints", "https://a.example/wh,https://b.example/wh",
		"--webhook-secret", "wh-s",
		"--admin-token", "adm-t",
		"--executor", "subprocess",
		"--container-engine", "docker",
		"--container-network", "evo-net",
		"--container-proxy-host", "host.docker.internal",
		"--microvm-backend", "wasmtime",
		"--firecracker-kernel", "/boot/vmlinux",
		"--firecracker-rootfs", "/boot/rootfs",
		"--firecracker-snapshot", "/boot/snap",
		"--firecracker-memfile", "/boot/mem",
		"--firecracker-tap", "tap0",
		"--microvm-proxy-host", "172.16.0.1",
		"--wasmtime-bin", "/usr/bin/wasmtime",
		"--wasm-python-module", "/opt/py.wasm",
		"--wasm-node-module", "/opt/node.wasm",
		"--egress-addr", "127.0.0.1:18080",
		"--llm-provider", "openai_compatible",
		"--llm-model", "gpt-test",
		"--llm-base-url", "https://llm.example/v1",
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("fs.Parse failed: %v", err)
	}
	cfg, setFlags, err := resolveConfigFromFlags(fs, rf)
	if err != nil {
		t.Fatalf("resolveConfigFromFlags failed: %v", err)
	}
	if !setFlags["node-id"] || cfg.NodeID != "n-cli" || cfg.StorageDriver != "embedded" || cfg.EventBusDriver != "webhook" {
		t.Fatalf("unexpected resolved cfg: %+v", cfg)
	}
	if cfg.ExecutorMode != "subprocess" || cfg.MicroVMBackend != "wasmtime" || cfg.LLMProvider != "openai_compatible" {
		t.Fatalf("unexpected executor/llm cfg: %+v", cfg)
	}
	if cfg.AdminToken != "adm-t" || cfg.EventBusWebhookSecret != "wh-s" || len(cfg.EventBusWebhookURLs) != 2 {
		t.Fatalf("unexpected secrets/endpoints cfg: %+v", cfg)
	}

	// Error paths for missing config/policy files
	fsBadCfg := flag.NewFlagSet("badcfg", flag.ContinueOnError)
	rfBadCfg := registerRuntimeFlags(fsBadCfg)
	_ = fsBadCfg.Parse([]string{"--config", filepath.Join(tmp, "missing.yaml")})
	if _, _, err := resolveConfigFromFlags(fsBadCfg, rfBadCfg); err == nil {
		t.Fatal("expected error for missing config file")
	}

	fsBadPol := flag.NewFlagSet("badpol", flag.ContinueOnError)
	rfBadPol := registerRuntimeFlags(fsBadPol)
	_ = fsBadPol.Parse([]string{"--policy", filepath.Join(tmp, "missing-pol.yaml")})
	if _, _, err := resolveConfigFromFlags(fsBadPol, rfBadPol); err == nil {
		t.Fatal("expected error for missing policy file")
	}
}
