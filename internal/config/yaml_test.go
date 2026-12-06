package config

import (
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

	// 错误语法必须带行号拒绝
	for _, bad := range []string{
		"\tkey: val",
		"key: [1, 2",
		"key: \"unterminated",
		"a: 1\n  bad_indent: 2",
	} {
		if _, err := ParseYAML(bad); err == nil {
			t.Errorf("expected ParseYAML error for %q", bad)
		}
	}
}
