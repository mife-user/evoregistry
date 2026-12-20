package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigFileFullSectionsAndErrorsCoverage(t *testing.T) {
	tmp := t.TempDir()
	fullYAML := `
mode: production
node_id: node-yaml-1
server:
  addr: ":8443"
  enable_console: false
  admin_token: "tok-yaml"
auth:
  principals:
    - id: dev1
      token: t-dev1
      roles: [developer, viewer]
      namespaces: [ns1, "*"]
audit:
  log_path: /tmp/audit.ndjson
storage:
  driver: embedded
  data_dir: /tmp/emb
  wal_path: /tmp/wal.jsonl
  embedded_auto_compact_ops: 200
  embedded_disable_fsync: true
event_bus:
  driver: webhook
  url: nats://127.0.0.1:4222
  stream: EVO
  webhook_secret: wh-s
  webhook_urls:
    - https://peer.example.com/ingest
executor:
  mode: subprocess
  egress_proxy_addr: 127.0.0.1:0
  enable_egress_proxy: true
  container:
    engine: docker
    network: evo-net
    proxy_host: host.docker.internal
  microvm:
    backend: wasmtime
    firecracker_kernel: /boot/vmlinux
    firecracker_rootfs: /boot/rootfs
    firecracker_snapshot: /boot/snap
    firecracker_memfile: /boot/mem
    firecracker_tap: tap0
    proxy_host: 172.16.0.1
    wasmtime_binary: wasmtime
    wasm_python_module: /opt/py.wasm
    wasm_node_module: /opt/node.wasm
darwin:
  llm_provider: deterministic_local
  llm_model: local-v1
  llm_base_url: http://127.0.0.1:11434
  lock_driver: memory
  redis_addrs: [127.0.0.1:6379]
  budget:
    max_tokens_per_hour: 10000
    max_tokens_per_day: 100000
    max_tokens_per_tool_per_hour: 5000
    max_cost_usd_per_day: 5.5
telemetry:
  window_size: 20
  error_rate_threshold: 0.25
  min_samples: 5
otel:
  service_name: evo-test
  traces_endpoint: http://otel:4318/v1/traces
  metrics_endpoint: http://otel:4318/v1/metrics
  flush_interval_sec: 10
outbox:
  poll_interval_ms: 250
  base_backoff_ms: 100
  max_backoff_ms: 5000
  max_retries: 4
`
	cfgPath := filepath.Join(tmp, "full.yaml")
	if err := os.WriteFile(cfgPath, []byte(fullYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFile full failed: %v", err)
	}
	if cfg.Mode != "production" || cfg.NodeID != "node-yaml-1" || cfg.ListenAddr != ":8443" || cfg.StorageDriver != "embedded" {
		t.Fatalf("unexpected cfg parsed: %+v", cfg)
	}
	if len(cfg.RBACPrincipals) != 1 || cfg.RBACPrincipals[0].ID != "dev1" {
		t.Fatalf("unexpected principals: %+v", cfg.RBACPrincipals)
	}

	// Error paths
	for name, content := range map[string]string{
		"non-map":          "- a\n- b\n",
		"bad-principals":   "auth:\n  principals: not-a-list\n",
		"bad-principal-el": "auth:\n  principals:\n    - scalar\n",
		"bad-role":         "auth:\n  principals:\n    - id: u\n      token: t\n      roles: [wizard]\n",
		"missing-fields":   "auth:\n  principals:\n    - id: u\n      roles: [viewer]\n",
	} {
		p := filepath.Join(tmp, name+".yaml")
		_ = os.WriteFile(p, []byte(content), 0o600)
		if _, err := LoadConfigFile(p); err == nil {
			t.Errorf("case %q expected error, got nil", name)
		}
	}
	// Policy YAML error & valid paths
	polPath := filepath.Join(tmp, "pol.yaml")
	_ = os.WriteFile(polPath, []byte("pipelines:\n  default:\n    - trigger: io.evoregistry.evolution.quarantined.v1\n      plugin: oncall\n      url: https://hooks.example.com/x\n      timeout_ms: 1500\n      rate_limit_per_minute: 5\n      dedupe_window_sec: 30\n"), 0o600)
	if rules, err := LoadPolicyFile(polPath); err != nil || len(rules) == 0 {
		t.Fatalf("LoadPolicyFile valid failed: len=%d err=%v", len(rules), err)
	}
	badPol := filepath.Join(tmp, "badpol.yaml")
	_ = os.WriteFile(badPol, []byte("other: {}\n"), 0o600)
	if _, err := LoadPolicyFile(badPol); err == nil {
		t.Error("expected error for missing pipelines mapping")
	}
}
