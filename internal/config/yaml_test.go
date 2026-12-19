package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseYAMLAndLoadRealRepoConfigAndPolicyFiles(t *testing.T) {
	// 1. 直接解析仓库真实配置文件 configs/config.dev.yaml
	devCfg, err := LoadConfigFile(filepath.Join("..", "..", "configs", "config.dev.yaml"))
	if err != nil {
		t.Fatalf("LoadConfigFile(config.dev.yaml) failed: %v", err)
	}
	if devCfg.Mode != "dev" || devCfg.ListenAddr != "127.0.0.1:8080" || devCfg.StorageDriver != "memory_wal" ||
		devCfg.ExecutorMode != "subprocess" || devCfg.LLMProvider != "deterministic_local" || devCfg.Telemetry.WindowSize != 20 {
		t.Fatalf("unexpected parsed config.dev.yaml: %+v", devCfg)
	}

	// 2. 直接解析 configs/config.prod.yaml 并验证 ${ENV_VAR} 环境变量展开
	t.Setenv("EVOREGISTRY_PG_DSN", "postgres://user:pass@pg:5432/evo")
	prodCfg, err := LoadConfigFile(filepath.Join("..", "..", "configs", "config.prod.yaml"))
	if err != nil {
		t.Fatalf("LoadConfigFile(config.prod.yaml) failed: %v", err)
	}
	if prodCfg.Mode != "production" || prodCfg.EgressProxyAddr != "0.0.0.0:18081" || prodCfg.LLMProvider != "anthropic" || prodCfg.EnableConsole {
		t.Fatalf("unexpected parsed config.prod.yaml: %+v", prodCfg)
	}

	// 3. 直接解析 configs/registry-policy.example.yaml（含 production/*、多级嵌套与 headers）
	rules, err := LoadPolicyFile(filepath.Join("..", "..", "configs", "registry-policy.example.yaml"))
	if err != nil {
		t.Fatalf("LoadPolicyFile failed: %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("expected 3 policy rules, got %d (%+v)", len(rules), rules)
	}
	foundCustomHeader := false
	for _, r := range rules {
		if r.NamespacePattern != "production/*" {
			t.Fatalf("expected namespace production/*, got %q", r.NamespacePattern)
		}
		if r.Plugin == "custom_webhook" && r.Headers["X-Cluster-Env"] == "staging-replay-pool" {
			foundCustomHeader = true
		}
	}
	if !foundCustomHeader {
		t.Fatalf("expected custom_webhook X-Cluster-Env header parsed, got %+v", rules)
	}

	// 4. 解析 PRD 3.2 复杂 Skill YAML（含 flow array、JSONPath、metadata + spec）
	skillYAML := `
kind: Skill
apiVersion: evoregistry.io/v3.1
metadata:
  name: skill:analyze_company_health
spec:
  timeout_ms: 8000
  nodes:
    - id: fetch_report
      tool_ref: tool:search_financial_report@stable
      timeout_ms: 6000
      input_mapping:
        ticker: "$.input.company_ticker"
        year: "$.input.fiscal_year"
    - id: synthesize_risk
      tool_ref: tool:financial_risk_calculator@stable
      depends_on: ["fetch_report"]
      input_mapping:
        revenue: "$.nodes.fetch_report.output.revenue_usd"
`
	sk, err := ParseSkillYAML([]byte(skillYAML))
	if err != nil {
		t.Fatalf("ParseSkillYAML failed: %v", err)
	}
	if sk.Name != "skill:analyze_company_health" || sk.TimeoutMS != 8000 || len(sk.Nodes) != 2 ||
		len(sk.Nodes[1].DependsOn) != 1 || sk.Nodes[1].DependsOn[0] != "fetch_report" {
		t.Fatalf("unexpected parsed Skill YAML: %+v", sk)
	}
}

func TestParseYAMLConstructsAndSyntaxErrors(t *testing.T) {
	sample := `
# leading comment
url: https://example.com/api#fragment # trailing comment
quoted_hash: "val # kept"
single_quote: 'it''s ok'
flag: true
count: 42
ratio: 0.85
nothing: null
flow_arr: [1, "two, three", {k: v}]
block_lit: |-
  line1
  line2
block_fold: >
  hello
  world
`
	v, err := ParseYAML(sample)
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	m := v.(map[string]any)
	if m["url"] != "https://example.com/api#fragment" ||
		m["quoted_hash"] != "val # kept" ||
		m["single_quote"] != "it's ok" ||
		m["flag"] != true ||
		m["count"] != int64(42) ||
		m["ratio"] != 0.85 ||
		m["nothing"] != nil ||
		m["block_lit"] != "line1\nline2" ||
		!strings.HasPrefix(m["block_fold"].(string), "hello world") {
		t.Fatalf("unexpected parsed scalars/blocks: %+v", m)
	}
	arr := m["flow_arr"].([]any)
	if len(arr) != 3 || arr[0] != int64(1) || arr[1] != "two, three" {
		t.Fatalf("unexpected flow_arr: %+v", arr)
	}

	// ${VAR:-default} 展开
	if got := ExpandEnvString("http://${UNSET_HOST_XYZ:-127.0.0.1}:8080"); got != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected ExpandEnvString: %q", got)
	}

	// 错语法必须带行号拒绝
	for _, bad := range []string{
		"\tkey: val",
		"key: [1, 2",
		"key: \"unterminated",
		"a: 1\n  bad_indent: 2",
		`key: "a" "b"`,
		`key: 'a' 'b'`,
	} {
		if _, err := ParseYAML(bad); err == nil {
			t.Errorf("expected ParseYAML error for %q", bad)
		}
	}
}

func TestParseYAMLEdgeCasesConfigValidationAndPolicyDeterminism(t *testing.T) {
	// 1. UTF-8 BOM + CRLF + 同缩进嵌套序列 (- depends_on:\n  - fetch) + 流式紧缩冒号 + nan/inf 字符串 + 块标量前导注释
	bomCRLF := "\xef\xbb\xbf---\r\n" +
		"tight: {\"a\":1,\"b\":[2,3]}\r\n" +
		"word_nan: nan\r\n" +
		"word_inf: inf\r\n" +
		"win_path: C:\\tools\\demo\r\n" +
		"notes: |+\r\n" +
		"  # pre-comment skipped cleanly\r\n" +
		"  first\r\n\r\n" +
		"  second\r\n" +
		"nodes:\r\n" +
		"  - id: n2\r\n" +
		"    depends_on:\r\n" +
		"    - n1\r\n" +
		"    - n0\r\n" +
		"...\r\n"
	parsed, err := ParseYAML(bomCRLF)
	if err != nil {
		t.Fatalf("ParseYAML BOM/CRLF/nested-seq failed: %v", err)
	}
	m := parsed.(map[string]any)
	tight := m["tight"].(map[string]any)
	if tight["a"] != int64(1) {
		t.Fatalf("expected tight flow map a=1, got %+v", tight)
	}
	if m["word_nan"] != "nan" || m["word_inf"] != "inf" || m["win_path"] != `C:\tools\demo` {
		t.Fatalf("unexpected scalars: %+v", m)
	}
	nodes := m["nodes"].([]any)
	n2 := nodes[0].(map[string]any)
	deps := n2["depends_on"].([]any)
	if len(deps) != 2 || deps[0] != "n1" || deps[1] != "n0" {
		t.Fatalf("expected same-indent depends_on parsed, got %+v", deps)
	}

	// 2. Skill YAML 含 "nan" 值也能正常 json.Marshal -> SkillSpec
	skYAML := "name: skill:nan_safe\ndescription: nan\nnodes:\n  - id: s1\n    tool_ref: tool:a@stable\n    depends_on:\n    - s0\n"
	sk, err := ParseSkillYAML([]byte(skYAML))
	if err != nil || sk.Description != "nan" || len(sk.Nodes[0].DependsOn) != 1 {
		t.Fatalf("ParseSkillYAML failed: err=%v sk=%+v", err, sk)
	}

	// 3. 转义环境变量 $${ESCAPED} 与无默认值未定义变量
	if got := ExpandEnvString("$${LITERAL_VAR}-${UNSET_PLAIN_XYZ}-${SET_OR_DEF:-dflt}"); got != "${LITERAL_VAR}--dflt" {
		t.Fatalf("unexpected ExpandEnvString: %q", got)
	}

	// 4. LoadConfigFile 加载 admin_token、sandbox container、embedded 参数并拦截非法 SLA
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "good.yaml")
	goodContent := `
server:
  addr: 127.0.0.1:9090
  admin_token: sec-token
storage:
  driver: embedded
  data_dir: ./tmp-emb
  auto_compact_ops: 64
  disable_fsync: true
sandbox:
  driver: container
  container_engine: podman
  container_network: iso-net
  container_proxy_host: host.containers.internal
telemetry:
  sla_success_rate: 0.99
`
	if err := os.WriteFile(goodPath, []byte(goodContent), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(goodPath)
	if err != nil {
		t.Fatalf("LoadConfigFile failed: %v", err)
	}
	if cfg.AdminToken != "sec-token" || cfg.EmbeddedAutoCompactOps != 64 || !cfg.EmbeddedDisableFsync ||
		cfg.ContainerEngine != "podman" || cfg.ContainerNetwork != "iso-net" || cfg.ContainerProxyHost != "host.containers.internal" {
		t.Fatalf("unexpected extended LoadConfigFile fields: %+v", cfg)
	}

	badPath := filepath.Join(dir, "bad-sla.yaml")
	if err := os.WriteFile(badPath, []byte("telemetry:\n  sla_success_rate: 1.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFile(badPath); err == nil {
		t.Fatal("expected LoadConfigFile to reject sla_success_rate > 1")
	}

	// 5. LoadPolicyFile 按 namespace key 排序保证顺序确定性
	polPath := filepath.Join(dir, "policy.yaml")
	polContent := `
pipelines:
  "z/*":
    - trigger: evolution_quarantined
      plugin: p_z
  "a/*":
    - trigger: evolution_quarantined
      plugin: p_a
`
	if err := os.WriteFile(polPath, []byte(polContent), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		rules, err := LoadPolicyFile(polPath)
		if err != nil || len(rules) != 2 || rules[0].NamespacePattern != "a/*" || rules[1].NamespacePattern != "z/*" {
			t.Fatalf("expected deterministic sorted policy rules, got err=%v rules=%+v", err, rules)
		}
	}
}

func TestLoadConfigFileMicroVMSettings(t *testing.T) {
	dir := t.TempDir()
	fcPath := filepath.Join(dir, "fc.yaml")
	fcYAML := `
sandbox:
  driver: firecracker
  firecracker_kernel: /var/lib/evoreg/vmlinux
  firecracker_rootfs: /var/lib/evoreg/rootfs.ext4
  firecracker_snapshot: /var/lib/evoreg/vm.snap
  firecracker_memfile: /var/lib/evoreg/vm.mem
  firecracker_tap: tap0
  microvm_proxy_host: 172.16.0.1
`
	if err := os.WriteFile(fcPath, []byte(fcYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(fcPath)
	if err != nil {
		t.Fatalf("LoadConfigFile(fc.yaml) failed: %v", err)
	}
	if cfg.ExecutorMode != "microvm" || cfg.MicroVMBackend != "firecracker" ||
		cfg.FirecrackerKernel != "/var/lib/evoreg/vmlinux" ||
		cfg.FirecrackerRootfs != "/var/lib/evoreg/rootfs.ext4" ||
		cfg.FirecrackerSnapshot != "/var/lib/evoreg/vm.snap" ||
		cfg.FirecrackerMemFile != "/var/lib/evoreg/vm.mem" ||
		cfg.FirecrackerTap != "tap0" ||
		cfg.MicroVMProxyHost != "172.16.0.1" {
		t.Fatalf("unexpected microvm firecracker config: %+v", cfg)
	}

	wtPath := filepath.Join(dir, "wt.yaml")
	wtYAML := `
sandbox:
  driver: wasmtime
  wasmtime_binary: /usr/local/bin/wasmtime
  wasm_python_module: /opt/wasi/python3.wasm
  wasm_node_module: /opt/wasi/node.wasm
`
	if err := os.WriteFile(wtPath, []byte(wtYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	wtCfg, err := LoadConfigFile(wtPath)
	if err != nil {
		t.Fatalf("LoadConfigFile(wt.yaml) failed: %v", err)
	}
	if wtCfg.ExecutorMode != "microvm" || wtCfg.MicroVMBackend != "wasmtime" ||
		wtCfg.WasmtimeBinary != "/usr/local/bin/wasmtime" ||
		wtCfg.WasmPythonModule != "/opt/wasi/python3.wasm" ||
		wtCfg.WasmNodeModule != "/opt/wasi/node.wasm" {
		t.Fatalf("unexpected microvm wasmtime config: %+v", wtCfg)
	}

	// 非法 sandbox.driver 和 microvm_backend 必须报错，禁止静默回退到 mock
	badDrvPath := filepath.Join(dir, "bad-drv.yaml")
	if err := os.WriteFile(badDrvPath, []byte("sandbox:\n  driver: fireracker\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFile(badDrvPath); err == nil {
		t.Fatal("expected LoadConfigFile to reject invalid sandbox.driver")
	}

	badBackendPath := filepath.Join(dir, "bad-backend.yaml")
	if err := os.WriteFile(badBackendPath, []byte("sandbox:\n  driver: microvm\n  microvm_backend: qemu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFile(badBackendPath); err == nil {
		t.Fatal("expected LoadConfigFile to reject invalid sandbox.microvm_backend")
	}
}

func TestLoadPolicyAndConfigWebhookSettings(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg-pol.yaml")
	cfgYAML := `
policy:
  live_delivery: true
  webhook_secret: pol-secret-1
  callback_base_url: https://registry.example.com/v1/policy/callback
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFile policy section failed: %v", err)
	}
	if !cfg.PolicyLiveDelivery || cfg.PolicyWebhookSecret != "pol-secret-1" || cfg.PolicyCallbackBaseURL != "https://registry.example.com/v1/policy/callback" {
		t.Fatalf("unexpected policy config fields: %+v", cfg)
	}

	polPath := filepath.Join(dir, "pol-ext.yaml")
	polYAML := `
pipelines:
  "production/*":
    - trigger: io.evoregistry.evolution.quarantined.v1
      plugin: pagerduty_alert
      url: https://events.pagerduty.com/v2/enqueue
      async: true
      secret: rule-secret
      max_retries: 2
      routing_key: rk-abc
      severity: critical
      escalation_policy: agent-oncall
      channel: "#ai-ops"
      mentioned_list: ["alice", "bob"]
      notify_channels: ["wecom://group1", "slack://#ai-ops"]
`
	if err := os.WriteFile(polPath, []byte(polYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	rules, err := LoadPolicyFile(polPath)
	if err != nil || len(rules) != 1 {
		t.Fatalf("LoadPolicyFile extended failed: err=%v rules=%+v", err, rules)
	}
	r := rules[0]
	if !r.Async || r.Secret != "rule-secret" || r.MaxRetries != 2 || r.RoutingKey != "rk-abc" ||
		r.Severity != "critical" || r.EscalationPolicy != "agent-oncall" || r.Channel != "#ai-ops" ||
		len(r.MentionedList) != 2 || len(r.NotifyChannels) != 2 {
		t.Fatalf("unexpected parsed extended policy rule: %+v", r)
	}
}

func TestLoadConfigFileRBACAndAudit(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "rbac.yaml")
	goodYAML := `
auth:
  principals:
    - id: sec-team
      token: tok-sec
      roles: ["security_admin"]
      namespaces: ["tenant-a", "tenant-b"]
audit:
  log_path: ./data/audit.jsonl
`
	if err := os.WriteFile(goodPath, []byte(goodYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(goodPath)
	if err != nil {
		t.Fatalf("LoadConfigFile RBAC failed: %v", err)
	}
	if len(cfg.RBACPrincipals) != 1 || cfg.RBACPrincipals[0].ID != "sec-team" || cfg.AuditLogPath != "./data/audit.jsonl" {
		t.Fatalf("unexpected RBAC/audit config: %+v", cfg)
	}

	badRolePath := filepath.Join(dir, "bad-role.yaml")
	if err := os.WriteFile(badRolePath, []byte("auth:\n  principals:\n    - id: x\n      token: t\n      roles: [\"root_god\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFile(badRolePath); err == nil {
		t.Fatal("expected invalid RBAC role rejected")
	}

	badNSPath := filepath.Join(dir, "bad-ns.yaml")
	if err := os.WriteFile(badNSPath, []byte("auth:\n  principals:\n    - id: x\n      token: t\n      roles: [\"viewer\"]\n      namespaces: [\"../escape\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFile(badNSPath); err == nil {
		t.Fatal("expected invalid RBAC namespace rejected")
	}
}

func TestObservabilityConfigAndTemplates(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "obs.yaml")
	obsYAML := `
observability:
  service_name: evoregistry-prod
  otlp_traces_endpoint: http://otel:4318/v1/traces
  otlp_metrics_endpoint: http://otel:4318/v1/metrics
  flush_interval_sec: 10
`
	if err := os.WriteFile(cfgPath, []byte(obsYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFile observability failed: %v", err)
	}
	if cfg.OTelServiceName != "evoregistry-prod" ||
		cfg.OTelTracesEndpoint != "http://otel:4318/v1/traces" ||
		cfg.OTelMetricsEndpoint != "http://otel:4318/v1/metrics" ||
		cfg.OTelFlushIntervalSec != 10 {
		t.Fatalf("unexpected observability config: %+v", cfg)
	}

	// 校验 Grafana Dashboard JSON 模板合法
	dashRaw, err := os.ReadFile(filepath.Join("..", "..", "deployments", "observability", "grafana-dashboard.json"))
	if err != nil {
		t.Fatalf("read grafana-dashboard.json failed: %v", err)
	}
	var dash map[string]any
	if err := json.Unmarshal(dashRaw, &dash); err != nil {
		t.Fatalf("invalid grafana-dashboard.json: %v", err)
	}
	if panels, ok := dash["panels"].([]any); !ok || len(panels) < 4 {
		t.Fatalf("expected grafana panels array, got %+v", dash["panels"])
	}

	// 校验 Prometheus Alert Rules YAML 模板合法
	alertsRaw, err := os.ReadFile(filepath.Join("..", "..", "deployments", "observability", "prometheus-alerts.yaml"))
	if err != nil {
		t.Fatalf("read prometheus-alerts.yaml failed: %v", err)
	}
	parsedAlerts, err := ParseYAML(string(alertsRaw))
	if err != nil {
		t.Fatalf("ParseYAML(prometheus-alerts.yaml) failed: %v", err)
	}
	root, ok := parsedAlerts.(map[string]any)
	if !ok {
		t.Fatalf("expected mapping root in prometheus-alerts.yaml")
	}
	if groups, ok := root["groups"].([]any); !ok || len(groups) == 0 {
		t.Fatalf("expected non-empty groups in prometheus-alerts.yaml")
	}

	// 校验 Helm Chart.yaml、values.yaml 与 GitHub Release Workflow YAML 可合法解析
	for _, rel := range []string{
		filepath.Join("..", "..", "deployments", "helm", "evoregistry", "Chart.yaml"),
		filepath.Join("..", "..", "deployments", "helm", "evoregistry", "values.yaml"),
		filepath.Join("..", "..", ".github", "workflows", "release.yml"),
	} {
		raw, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s failed: %v", rel, err)
		}
		if _, err := ParseYAML(string(raw)); err != nil {
			t.Fatalf("ParseYAML(%s) failed: %v", rel, err)
		}
	}

	// LoadConfigFile 缺失 mode 字段时默认 standalone（严禁静默降级 dev）
	noModePath := filepath.Join(t.TempDir(), "no-mode.yaml")
	if err := os.WriteFile(noModePath, []byte("server:\n  addr: \"127.0.0.1:9090\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noModeCfg, err := LoadConfigFile(noModePath)
	if err != nil {
		t.Fatalf("LoadConfigFile no-mode failed: %v", err)
	}
	if noModeCfg.Mode != "standalone" {
		t.Fatalf("expected missing mode to default to standalone, got %q", noModeCfg.Mode)
	}
}

func TestH305YAMLHardeningDepthBlockScalarQuotesEscapesAndDupKeys(t *testing.T) {
	// 1. 深嵌套保护（>64 层块映射、块序列、流式嵌套）
	var deepMap strings.Builder
	for i := 0; i < 80; i++ {
		deepMap.WriteString(strings.Repeat("  ", i))
		deepMap.WriteString("k:\n")
	}
	deepMap.WriteString(strings.Repeat("  ", 80))
	deepMap.WriteString("leaf\n")
	if _, err := ParseYAML(deepMap.String()); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected depth error on 80-level nested mapping, got %v", err)
	}
	deepFlow := "a: " + strings.Repeat("[", 80) + "1" + strings.Repeat("]", 80)
	if _, err := ParseYAML(deepFlow); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected depth error on 80-level nested flow array, got %v", err)
	}

	// 2. 块标量首行 '#' 与 Shebang 完整保留，块内前导 tab 不误报，顶层 tab 仍拒绝
	scriptYAML := "script: |\n  #!/usr/bin/env python3\n  # header comment\n  def f():\n  \treturn 1\nnext: ok\n"
	parsed, err := ParseYAML(scriptYAML)
	if err != nil {
		t.Fatalf("ParseYAML block scalar with shebang/tab failed: %v", err)
	}
	m := parsed.(map[string]any)
	wantScript := "#!/usr/bin/env python3\n# header comment\ndef f():\n\treturn 1\n"
	if m["script"] != wantScript || m["next"] != "ok" {
		t.Fatalf("unexpected block scalar parse:\ngot:  %q (next=%v)\nwant: %q", m["script"], m["next"], wantScript)
	}
	if _, err := ParseYAML("\tbad: 1\n"); err == nil {
		t.Fatal("expected top-level tab indentation rejected")
	}

	// 3. 普通标量内部撇号不得破坏注释剥离或流式逗号拆分
	apostropheYAML := "note: It's ok # trailing comment\narr: [It's ok, don't stop]\n"
	apParsed, err := ParseYAML(apostropheYAML)
	if err != nil {
		t.Fatalf("ParseYAML apostrophe failed: %v", err)
	}
	am := apParsed.(map[string]any)
	if am["note"] != "It's ok" {
		t.Fatalf("expected apostrophe note comment stripped, got %q", am["note"])
	}
	arr := am["arr"].([]any)
	if len(arr) != 2 || arr[0] != "It's ok" || arr[1] != "don't stop" {
		t.Fatalf("unexpected flow array with apostrophes: %+v", arr)
	}

	// 4. 非法转义与代理区 Unicode 必须拒绝，合法 YAML 1.2 转义正常解析
	for _, bad := range []string{
		`path: "C:\data"`,
		`bad: "hello\q"`,
		`sur: "\uD800"`,
		`badx: "\xZZ"`,
	} {
		if _, err := ParseYAML(bad); err == nil {
			t.Errorf("expected ParseYAML to reject %q", bad)
		}
	}
	goodEsc, err := ParseYAML(`ok: "\n\t\\\"\x41\u4e2d"`)
	if err != nil || goodEsc.(map[string]any)["ok"] != "\n\t\\\"A中" {
		t.Fatalf("expected valid escapes parsed, err=%v got=%#v", err, goodEsc)
	}

	// 5. 重复键（块映射、序列内联映射、流式映射）必须拒绝
	for _, dup := range []string{
		"admin_token: a\nadmin_token: b\n",
		"items:\n  - name: x\n    name: y\n",
		"m: {a: 1, a: 2}\n",
	} {
		if _, err := ParseYAML(dup); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("expected duplicate key error for %q, got %v", dup, err)
		}
	}

	// 6. ExpandEnvVars 对超深人工嵌套结构不栈溢出
	var deepObj any = "${HOME}"
	for i := 0; i < 100; i++ {
		deepObj = map[string]any{"n": deepObj}
	}
	_ = ExpandEnvVars(deepObj)

	// 7. 审查回归：\xC3 输出合法 UTF-8 Latin-1 字符（非非法裸字节）、|+ EOF 换行精确、普通标量冒号后引号不误触发
	latinParsed, err := ParseYAML(`c: "\xC3"`)
	if err != nil || latinParsed.(map[string]any)["c"] != "\u00c3" {
		t.Fatalf("expected \\xC3 decoded as UTF-8 U+00C3, err=%v got=%#v", err, latinParsed)
	}
	keep1, err := ParseYAML("a: |+\n  line1\n")
	if err != nil || keep1.(map[string]any)["a"] != "line1\n" {
		t.Fatalf("expected |+ at EOF to keep single newline, err=%v got=%#v", err, keep1)
	}
	keepEmpty, err := ParseYAML("a: |+\n")
	if err != nil || keepEmpty.(map[string]any)["a"] != "" {
		t.Fatalf("expected empty |+ at EOF to be empty string, err=%v got=%#v", err, keepEmpty)
	}
	colonQuote, err := ParseYAML("msg: error:\"timeout # comment\narr: [error:\"timeout, ok]\n")
	if err != nil {
		t.Fatalf("expected colon-before-quote in plain scalar parsed cleanly: %v", err)
	}
	cqm := colonQuote.(map[string]any)
	if cqm["msg"] != `error:"timeout` {
		t.Fatalf("unexpected msg with colon-before-quote: %q", cqm["msg"])
	}
	cqArr := cqm["arr"].([]any)
	if len(cqArr) != 2 || cqArr[0] != `error:"timeout` || cqArr[1] != "ok" {
		t.Fatalf("unexpected arr with colon-before-quote: %+v", cqArr)
	}
	hugeFlow := "x: [" + strings.Repeat("1,", 50005) + "1]"
	if _, err := ParseYAML(hugeFlow); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("expected huge flow array rejected by node budget, got %v", err)
	}
}
