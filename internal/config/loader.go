package config

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/evoregistry/evoregistry/internal/authz"
	"github.com/evoregistry/evoregistry/internal/policy"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

// LoadConfigFile 从 YAML 配置文件解析并合并为运行时 Config（支持 ${VAR:-default} 展开）。
func LoadConfigFile(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	parsed, err := ParseYAML(string(raw))
	if err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	expanded := ExpandEnvVars(parsed)
	root, ok := expanded.(map[string]any)
	if !ok {
		return Config{}, fmt.Errorf("config %q root must be a YAML mapping", path)
	}

	cfg := DefaultDevConfig()
	// Fail-Closed：从配置文件加载时默认 standalone，只有显式声明 mode: dev 才进入免密开发模式。
	cfg.Mode = "standalone"
	if m, ok := asString(root["mode"]); ok && strings.TrimSpace(m) != "" {
		cfg.Mode = strings.TrimSpace(m)
	}
	if nid, ok := asString(root["node_id"]); ok && nid != "" {
		cfg.NodeID = nid
	}
	if srv, ok := asMap(root["server"]); ok {
		if addr, ok := asString(srv["addr"]); ok && addr != "" {
			cfg.ListenAddr = addr
		}
		if nid, ok := asString(srv["node_id"]); ok && nid != "" && cfg.NodeID == "" {
			cfg.NodeID = nid
		}
		if b, ok := asBool(srv["enable_console"]); ok {
			cfg.EnableConsole = b
		}
		if tok, ok := asString(srv["admin_token"]); ok && tok != "" {
			cfg.AdminToken = tok
		}
	}
	if authMap, ok := asMap(root["auth"]); ok {
		if cfg.AdminToken == "" {
			if tok, ok := asString(authMap["admin_token"]); ok && tok != "" {
				cfg.AdminToken = tok
			}
		}
		if rawPrincipals, exists := authMap["principals"]; exists {
			items, ok := rawPrincipals.([]any)
			if !ok {
				return Config{}, fmt.Errorf("config %q auth.principals must be a sequence", path)
			}
			for i, item := range items {
				pm, ok := asMap(item)
				if !ok {
					return Config{}, fmt.Errorf("config %q auth.principals[%d] must be a mapping", path, i)
				}
				id, _ := asString(pm["id"])
				tok, _ := asString(pm["token"])
				rawRoles := asStringSlice(pm["roles"])
				roles := make([]authz.Role, 0, len(rawRoles))
				for _, rs := range rawRoles {
					r := authz.Role(strings.ToLower(strings.TrimSpace(rs)))
					if err := authz.ValidateRole(r); err != nil {
						return Config{}, fmt.Errorf("config %q auth.principals[%d]: %w", path, i, err)
					}
					roles = append(roles, r)
				}
				rawNS := asStringSlice(pm["namespaces"])
				for _, ns := range rawNS {
					if strings.TrimSpace(ns) == authz.WildcardNS {
						continue
					}
					if _, err := authz.NormalizeNamespace(ns); err != nil {
						return Config{}, fmt.Errorf("config %q auth.principals[%d]: %w", path, i, err)
					}
				}
				if strings.TrimSpace(id) == "" || strings.TrimSpace(tok) == "" || len(roles) == 0 {
					return Config{}, fmt.Errorf("config %q auth.principals[%d] requires id, token, and roles", path, i)
				}
				cfg.RBACPrincipals = append(cfg.RBACPrincipals, authz.Principal{
					ID:         strings.TrimSpace(id),
					Token:      strings.TrimSpace(tok),
					Roles:      roles,
					Namespaces: rawNS,
				})
			}
		}
	}
	if auditMap, ok := asMap(root["audit"]); ok {
		if lp, ok := asString(auditMap["log_path"]); ok {
			cfg.AuditLogPath = lp
		}
	}
	if st, ok := asMap(root["storage"]); ok {
		if drv, ok := asString(st["driver"]); ok && drv != "" {
			cfg.StorageDriver = drv
		}
		if dsn, ok := asString(st["dsn"]); ok {
			cfg.StorageDSN = dsn
		}
		if wp, ok := asString(st["wal_path"]); ok {
			cfg.WALPath = wp
		}
		if dd, ok := asString(st["data_dir"]); ok {
			cfg.DataDir = dd
		}
		if ops, ok := asInt(st["auto_compact_ops"]); ok && ops > 0 {
			cfg.EmbeddedAutoCompactOps = ops
		}
		if df, ok := asBool(st["disable_fsync"]); ok {
			cfg.EmbeddedDisableFsync = df
		}
		if pollMS, ok := asInt(st["outbox_poll_interval_ms"]); ok && pollMS > 0 {
			cfg.Outbox.PollInterval = time.Duration(pollMS) * time.Millisecond
		}
	}
	if eb, ok := asMap(root["event_bus"]); ok {
		if drv, ok := asString(eb["driver"]); ok && drv != "" {
			cfg.EventBusDriver = drv
		}
		if u, ok := asString(eb["url"]); ok {
			cfg.EventBusURL = u
		}
		if s, ok := asString(eb["stream"]); ok && s != "" {
			cfg.EventBusStream = s
		}
		if p, ok := asString(eb["subject_prefix"]); ok {
			cfg.EventBusSubjectPrefix = p
		}
		if qg, ok := asString(eb["queue_group"]); ok {
			cfg.EventBusQueueGroup = qg
		}
		if sec, ok := asString(eb["webhook_secret"]); ok {
			cfg.EventBusWebhookSecret = sec
		}
		if rawEps, exists := eb["webhook_endpoints"]; exists {
			switch tv := rawEps.(type) {
			case []any:
				for _, item := range tv {
					if s, ok := asString(item); ok && strings.TrimSpace(s) != "" {
						cfg.EventBusWebhookURLs = append(cfg.EventBusWebhookURLs, strings.TrimSpace(s))
					}
				}
			case string:
				for _, part := range strings.Split(tv, ",") {
					if p := strings.TrimSpace(part); p != "" {
						cfg.EventBusWebhookURLs = append(cfg.EventBusWebhookURLs, p)
					}
				}
			}
		}
	}
	if ep, ok := asMap(root["egress_proxy"]); ok {
		if addr, ok := asString(ep["addr"]); ok && addr != "" {
			cfg.EgressProxyAddr = addr
			cfg.EnableEgressProxy = true
		}
	}
	if tel, ok := asMap(root["telemetry"]); ok {
		if ws, ok := asInt(tel["window_size"]); ok && ws > 0 {
			cfg.Telemetry.WindowSize = ws
		}
		if ms, ok := asInt(tel["min_samples"]); ok && ms > 0 {
			cfg.Telemetry.MinSamples = ms
		}
		if rawRate, exists := tel["sla_success_rate"]; exists {
			rate, ok := asFloat(rawRate)
			if !ok || rate <= 0 || rate > 1 {
				return Config{}, fmt.Errorf("config %q invalid telemetry.sla_success_rate %v (expected 0 < rate <= 1)", path, rawRate)
			}
			cfg.Telemetry.SLASuccessRate = rate
		}
		if pc, ok := asInt(tel["probation_window_calls"]); ok && pc > 0 {
			cfg.Telemetry.ProbationPromoteSuccesses = pc
		}
		if pe, ok := asInt(tel["probation_max_consecutive_failures"]); ok && pe > 0 {
			cfg.Telemetry.ProbationMaxConsecutiveErrors = pe
		}
	}
	if sb, ok := asMap(root["sandbox"]); ok {
		if drv, ok := asString(sb["driver"]); ok && drv != "" {
			switch drv {
			case "local_subprocess", "subprocess":
				cfg.ExecutorMode = "subprocess"
			case "container", "docker", "podman":
				cfg.ExecutorMode = "container"
			case "microvm":
				cfg.ExecutorMode = "microvm"
			case "firecracker":
				cfg.ExecutorMode = "microvm"
				cfg.MicroVMBackend = "firecracker"
			case "wasmtime":
				cfg.ExecutorMode = "microvm"
				cfg.MicroVMBackend = "wasmtime"
			case "mock":
				cfg.ExecutorMode = "mock"
			default:
				return Config{}, fmt.Errorf("config %q invalid sandbox.driver %q (expected mock, subprocess, container, microvm, firecracker, or wasmtime)", path, drv)
			}
		}
		if eng, ok := asString(sb["container_engine"]); ok && eng != "" {
			cfg.ContainerEngine = eng
		}
		if netName, ok := asString(sb["container_network"]); ok {
			cfg.ContainerNetwork = netName
		}
		if proxyHost, ok := asString(sb["container_proxy_host"]); ok {
			cfg.ContainerProxyHost = proxyHost
		}
		if backend, ok := asString(sb["microvm_backend"]); ok && backend != "" {
			switch strings.ToLower(strings.TrimSpace(backend)) {
			case "auto", "firecracker", "wasmtime":
				cfg.MicroVMBackend = strings.ToLower(strings.TrimSpace(backend))
			default:
				return Config{}, fmt.Errorf("config %q invalid sandbox.microvm_backend %q (expected auto, firecracker, or wasmtime)", path, backend)
			}
		}
		if v, ok := asString(sb["firecracker_kernel"]); ok {
			cfg.FirecrackerKernel = v
		}
		if v, ok := asString(sb["firecracker_rootfs"]); ok {
			cfg.FirecrackerRootfs = v
		}
		if v, ok := asString(sb["firecracker_snapshot"]); ok {
			cfg.FirecrackerSnapshot = v
		}
		if v, ok := asString(sb["firecracker_memfile"]); ok {
			cfg.FirecrackerMemFile = v
		}
		if v, ok := asString(sb["firecracker_tap"]); ok {
			cfg.FirecrackerTap = v
		}
		if v, ok := asString(sb["microvm_proxy_host"]); ok {
			cfg.MicroVMProxyHost = v
		}
		if v, ok := asString(sb["wasmtime_binary"]); ok {
			cfg.WasmtimeBinary = v
		}
		if v, ok := asString(sb["wasm_python_module"]); ok {
			cfg.WasmPythonModule = v
		}
		if v, ok := asString(sb["wasm_node_module"]); ok {
			cfg.WasmNodeModule = v
		}
		if rawRoots, exists := sb["allowed_fs_roots"]; exists {
			cfg.AllowedFSRoots = appendFSRoots(cfg.AllowedFSRoots, rawRoots)
		}
	}
	if rtMap, ok := asMap(root["runtime"]); ok {
		if rawRoots, exists := rtMap["allowed_fs_roots"]; exists {
			cfg.AllowedFSRoots = appendFSRoots(cfg.AllowedFSRoots, rawRoots)
		}
	}
	if len(cfg.AllowedFSRoots) == 0 {
		if envRoots := strings.TrimSpace(os.Getenv("EVOREGISTRY_ALLOWED_FS_ROOTS")); envRoots != "" {
			cfg.AllowedFSRoots = appendFSRoots(nil, envRoots)
		}
	}
	if dw, ok := asMap(root["darwin"]); ok {
		if prov, ok := asString(dw["provider"]); ok && prov != "" {
			cfg.LLMProvider = prov
		}
		if model, ok := asString(dw["model"]); ok {
			cfg.LLMModel = model
		}
		if baseURL, ok := asString(dw["base_url"]); ok {
			cfg.LLMBaseURL = baseURL
		}
		if ld, ok := asString(dw["lock_driver"]); ok && ld != "" {
			cfg.DarwinLockDriver = ld
		}
		if rpw, ok := asString(dw["redis_password"]); ok {
			cfg.DarwinRedisPassword = rpw
		}
		if ra, exists := dw["redis_addrs"]; exists {
			switch tv := ra.(type) {
			case []any:
				for _, item := range tv {
					if s, ok := asString(item); ok && strings.TrimSpace(s) != "" {
						cfg.DarwinRedisAddrs = append(cfg.DarwinRedisAddrs, strings.TrimSpace(s))
					}
				}
			case string:
				for _, part := range strings.Split(tv, ",") {
					if p := strings.TrimSpace(part); p != "" {
						cfg.DarwinRedisAddrs = append(cfg.DarwinRedisAddrs, p)
					}
				}
			}
		}
		if bdg, ok := asMap(dw["budget"]); ok {
			if v, ok := asInt(bdg["max_tokens_per_hour"]); ok && v > 0 {
				cfg.DarwinBudget.MaxTokensPerHour = int64(v)
			}
			if v, ok := asInt(bdg["max_tokens_per_day"]); ok && v > 0 {
				cfg.DarwinBudget.MaxTokensPerDay = int64(v)
			}
			if v, ok := asInt(bdg["max_tokens_per_tool_per_hour"]); ok && v > 0 {
				cfg.DarwinBudget.MaxTokensPerToolPerHour = int64(v)
			}
			if v, ok := asFloat(bdg["max_cost_usd_per_day"]); ok && v > 0 {
				cfg.DarwinBudget.MaxCostUSDPerDay = v
			}
			if v, ok := asFloat(bdg["cost_per_1k_prompt_usd"]); ok && v > 0 {
				cfg.DarwinBudget.CostPer1KPromptUSD = v
			}
			if v, ok := asFloat(bdg["cost_per_1k_completion_usd"]); ok && v > 0 {
				cfg.DarwinBudget.CostPer1KCompletionUSD = v
			}
		}
	}
	if polCfg, ok := asMap(root["policy"]); ok {
		if b, ok := asBool(polCfg["live_delivery"]); ok {
			cfg.PolicyLiveDelivery = b
		}
		if sec, ok := asString(polCfg["webhook_secret"]); ok {
			cfg.PolicyWebhookSecret = sec
		}
		if cbURL, ok := asString(polCfg["callback_base_url"]); ok {
			cfg.PolicyCallbackBaseURL = cbURL
		}
		if ap, ok := asBool(polCfg["allow_private_ips"]); ok {
			cfg.PolicyAllowPrivateIPs = ap
		}
	}
	if obsCfg, ok := asMap(root["observability"]); ok {
		if sn, ok := asString(obsCfg["service_name"]); ok {
			cfg.OTelServiceName = sn
		}
		if te, ok := asString(obsCfg["otlp_traces_endpoint"]); ok {
			cfg.OTelTracesEndpoint = te
		}
		if me, ok := asString(obsCfg["otlp_metrics_endpoint"]); ok {
			cfg.OTelMetricsEndpoint = me
		}
		if fi, ok := asInt(obsCfg["flush_interval_sec"]); ok && fi > 0 {
			cfg.OTelFlushIntervalSec = fi
		}
	}
	return cfg, nil
}

// LoadPolicyFile 解析模式 C 的 registry-policy.yaml 企业策略路由清单。
func LoadPolicyFile(path string) ([]policy.Rule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy %q: %w", path, err)
	}
	parsed, err := ParseYAML(string(raw))
	if err != nil {
		return nil, fmt.Errorf("parse policy %q: %w", path, err)
	}
	expanded := ExpandEnvVars(parsed)
	root, ok := expanded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("policy %q root must be a YAML mapping", path)
	}
	pipelines, ok := asMap(root["pipelines"])
	if !ok {
		return nil, fmt.Errorf("policy %q missing pipelines mapping", path)
	}
	keys := make([]string, 0, len(pipelines))
	for nsPattern := range pipelines {
		keys = append(keys, nsPattern)
	}
	sort.Strings(keys)

	var rules []policy.Rule
	for _, nsPattern := range keys {
		rawList := pipelines[nsPattern]
		items, ok := rawList.([]any)
		if !ok {
			return nil, fmt.Errorf("policy pipeline %q must be a sequence", nsPattern)
		}
		for _, item := range items {
			m, ok := asMap(item)
			if !ok {
				return nil, fmt.Errorf("policy pipeline %q entry must be a mapping", nsPattern)
			}
			trig, _ := asString(m["trigger"])
			plug, _ := asString(m["plugin"])
			u, _ := asString(m["url"])
			tms, _ := asInt(m["timeout_ms"])
			rlm, _ := asInt(m["rate_limit_per_minute"])
			dws, _ := asInt(m["dedupe_window_sec"])
			sec, _ := asString(m["secret"])
			cbURL, _ := asString(m["callback_url"])
			asyncFlag, _ := asBool(m["async"])
			dryRunFlag, _ := asBool(m["dry_run"])
			maxRetries, _ := asInt(m["max_retries"])
			routingKey, _ := asString(m["routing_key"])
			severity, _ := asString(m["severity"])
			escPolicy, _ := asString(m["escalation_policy"])
			channel, _ := asString(m["channel"])
			notifyChannels := asStringSlice(m["notify_channels"])
			mentionedList := asStringSlice(m["mentioned_list"])
			var hdrs map[string]string
			if hm, ok := asMap(m["headers"]); ok {
				hdrs = make(map[string]string, len(hm))
				for hk, hv := range hm {
					if hs, ok := asString(hv); ok {
						hdrs[hk] = hs
					}
				}
			}
			rules = append(rules, policy.Rule{
				NamespacePattern:   nsPattern,
				TriggerEvent:       trig,
				Plugin:             plug,
				WebhookURL:         u,
				TimeoutMS:          tms,
				RateLimitPerMinute: rlm,
				DedupeWindowSec:    dws,
				Headers:            hdrs,
				Secret:             sec,
				CallbackURL:        cbURL,
				Async:              asyncFlag,
				DryRun:             dryRunFlag,
				MaxRetries:         maxRetries,
				RoutingKey:         routingKey,
				Severity:           severity,
				EscalationPolicy:   escPolicy,
				NotifyChannels:     notifyChannels,
				Channel:            channel,
				MentionedList:      mentionedList,
			})
		}
	}
	return rules, nil
}

// ParseSkillYAML 解析 PRD v3.1/v4.0 Skill YAML（支持 kind: Skill / metadata / spec 嵌套结构与扁平 SkillSpec）。
func ParseSkillYAML(data []byte) (v1.SkillSpec, error) {
	parsed, err := ParseYAML(string(data))
	if err != nil {
		return v1.SkillSpec{}, err
	}
	root, ok := parsed.(map[string]any)
	if !ok {
		return v1.SkillSpec{}, fmt.Errorf("skill YAML root must be a mapping")
	}

	// 兼容 Kubernetes 风格 manifest (metadata + spec)
	if specMap, hasSpec := asMap(root["spec"]); hasSpec {
		flat := make(map[string]any, len(specMap)+3)
		for k, v := range specMap {
			flat[k] = v
		}
		if meta, ok := asMap(root["metadata"]); ok {
			if name, ok := asString(meta["name"]); ok {
				flat["name"] = name
			}
			if ch, ok := asString(meta["content_hash"]); ok {
				flat["content_hash"] = ch
			}
			if desc, ok := asString(meta["description"]); ok {
				flat["description"] = desc
			}
		}
		root = flat
	}

	rawJSON, err := json.Marshal(root)
	if err != nil {
		return v1.SkillSpec{}, err
	}
	var sk v1.SkillSpec
	if err := json.Unmarshal(rawJSON, &sk); err != nil {
		return v1.SkillSpec{}, err
	}
	if strings.TrimSpace(sk.Name) == "" {
		return v1.SkillSpec{}, fmt.Errorf("skill YAML missing name")
	}
	return sk, nil
}

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func asStringSlice(raw any) []string {
	switch tv := raw.(type) {
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s, ok := asString(item); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return tv
	case string:
		if strings.TrimSpace(tv) == "" {
			return nil
		}
		return []string{strings.TrimSpace(tv)}
	default:
		return nil
	}
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func asBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func asInt(v any) (int, bool) {
	switch tv := v.(type) {
	case int:
		return tv, true
	case int64:
		return int(tv), true
	case float64:
		if math.Trunc(tv) != tv || math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		return int(tv), true
	default:
		return 0, false
	}
}

func asFloat(v any) (float64, bool) {
	switch tv := v.(type) {
	case float64:
		return tv, true
	case int64:
		return float64(tv), true
	case int:
		return float64(tv), true
	default:
		return 0, false
	}
}

func appendFSRoots(dst []string, raw any) []string {
	switch tv := raw.(type) {
	case []any:
		for _, item := range tv {
			if s, ok := asString(item); ok && strings.TrimSpace(s) != "" {
				dst = append(dst, strings.TrimSpace(s))
			}
		}
	case string:
		for _, part := range strings.Split(tv, ",") {
			if p := strings.TrimSpace(part); p != "" {
				dst = append(dst, p)
			}
		}
	}
	return dst
}
