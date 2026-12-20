package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/config"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..")
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatalf("read %s failed: %v", rel, err)
	}
	return string(data)
}

func TestResolveConfigFromFlagsEnvFallbackAndOverride(t *testing.T) {
	t.Setenv("EVOREGISTRY_ADMIN_TOKEN", "env-admin-tok")
	t.Setenv("EVOREGISTRY_WEBHOOK_SECRET", "env-webhook-sec")

	// 1. Omitted flags fall back to environment variables
	fs := flag.NewFlagSet("test-fallback", flag.ContinueOnError)
	rf := registerRuntimeFlags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	cfg, _, err := resolveConfigFromFlags(fs, rf)
	if err != nil {
		t.Fatalf("resolveConfigFromFlags failed: %v", err)
	}
	if cfg.AdminToken != "env-admin-tok" || cfg.EventBusWebhookSecret != "env-webhook-sec" {
		t.Fatalf("expected env fallbacks applied, got admin=%q webhook=%q", cfg.AdminToken, cfg.EventBusWebhookSecret)
	}

	// 2. Non-empty CLI flags override environment variables
	fs2 := flag.NewFlagSet("test-override", flag.ContinueOnError)
	rf2 := registerRuntimeFlags(fs2)
	if err := fs2.Parse([]string{"--admin-token", "flag-admin", "--webhook-secret", "flag-sec"}); err != nil {
		t.Fatalf("parse override failed: %v", err)
	}
	cfg2, _, err := resolveConfigFromFlags(fs2, rf2)
	if err != nil {
		t.Fatalf("resolveConfigFromFlags override failed: %v", err)
	}
	if cfg2.AdminToken != "flag-admin" || cfg2.EventBusWebhookSecret != "flag-sec" {
		t.Fatalf("expected CLI flags to override env, got admin=%q webhook=%q", cfg2.AdminToken, cfg2.EventBusWebhookSecret)
	}

	// 3. Explicit empty CLI flags override environment variables (do not silently re-inject env)
	fs3 := flag.NewFlagSet("test-explicit-empty", flag.ContinueOnError)
	rf3 := registerRuntimeFlags(fs3)
	if err := fs3.Parse([]string{"--admin-token=", "--webhook-secret="}); err != nil {
		t.Fatalf("parse explicit empty failed: %v", err)
	}
	cfg3, _, err := resolveConfigFromFlags(fs3, rf3)
	if err != nil {
		t.Fatalf("resolveConfigFromFlags explicit empty failed: %v", err)
	}
	if cfg3.AdminToken != "" || cfg3.EventBusWebhookSecret != "" {
		t.Fatalf("expected explicit empty flags to override env, got admin=%q webhook=%q", cfg3.AdminToken, cfg3.EventBusWebhookSecret)
	}

	// 4. --config file value takes precedence over env fallback when CLI flags are omitted
	cfgFile := filepath.Join(t.TempDir(), "custom.yaml")
	if err := os.WriteFile(cfgFile, []byte("mode: production\nauth:\n  admin_token: file-admin\nevent_bus:\n  webhook_secret: file-webhook\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs4 := flag.NewFlagSet("test-config-file", flag.ContinueOnError)
	rf4 := registerRuntimeFlags(fs4)
	if err := fs4.Parse([]string{"--config", cfgFile}); err != nil {
		t.Fatalf("parse config file failed: %v", err)
	}
	cfg4, _, err := resolveConfigFromFlags(fs4, rf4)
	if err != nil {
		t.Fatalf("resolveConfigFromFlags config file failed: %v", err)
	}
	if cfg4.Mode != "production" || cfg4.AdminToken != "file-admin" || cfg4.EventBusWebhookSecret != "file-webhook" {
		t.Fatalf("expected config file precedence, got mode=%q admin=%q webhook=%q", cfg4.Mode, cfg4.AdminToken, cfg4.EventBusWebhookSecret)
	}
}

type testRoundTripFunc func(*http.Request) (*http.Response, error)

func (f testRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCheckHealthSubcommandHelper(t *testing.T) {
	okClient := &http.Client{
		Transport: testRoundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"status":"ok"}`))}, nil
		}),
	}
	if err := checkHealthWithClient(context.Background(), "http://127.0.0.1:8080/v1/health", time.Second, okClient); err != nil {
		t.Fatalf("expected 200 OK healthcheck to succeed, got %v", err)
	}

	failClient := &http.Client{
		Transport: testRoundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader(""))}, nil
		}),
	}
	if err := checkHealthWithClient(context.Background(), "http://127.0.0.1:8080/v1/health", time.Second, failClient); err == nil {
		t.Fatalf("expected 503 healthcheck to fail")
	}

	errClient := &http.Client{
		Transport: testRoundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return nil, errors.New("connection refused")
		}),
	}
	if err := checkHealthWithClient(context.Background(), "http://127.0.0.1:1/v1/health", 200*time.Millisecond, errClient); err == nil {
		t.Fatalf("expected unreachable healthcheck to fail")
	}
}

type deadlineTrackingResponseWriter struct {
	*httptest.ResponseRecorder
	deadlineSet bool
}

func (w *deadlineTrackingResponseWriter) SetWriteDeadline(_ time.Time) error {
	w.deadlineSet = true
	return nil
}

func TestIsLoopbackListenAddrAndWriteTimeoutMiddleware(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8080", true},
		{"localhost:8080", true},
		{"[::1]:8080", true},
		{"::1", true},
		{"0.0.0.0:8080", false},
		{":8080", false},
		{"10.0.0.1:8080", false},
	}
	for _, tc := range cases {
		if got := isLoopbackListenAddr(tc.addr); got != tc.want {
			t.Errorf("isLoopbackListenAddr(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}

	h := withNonSSEWriteTimeout(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), 5*time.Second)

	dw := &deadlineTrackingResponseWriter{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(dw, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if !dw.deadlineSet || dw.Code != http.StatusOK {
		t.Fatalf("expected write deadline set on /v1/health, deadlineSet=%v code=%d", dw.deadlineSet, dw.Code)
	}

	dwSSE := &deadlineTrackingResponseWriter{ResponseRecorder: httptest.NewRecorder()}
	reqSSE := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	reqSSE.Header.Set("Accept", "text/event-stream")
	h.ServeHTTP(dwSSE, reqSSE)
	if dwSSE.deadlineSet || dwSSE.Code != http.StatusOK {
		t.Fatalf("expected write deadline skipped on SSE /mcp, deadlineSet=%v code=%d", dwSSE.deadlineSet, dwSSE.Code)
	}
}

func TestH401DockerfileHardeningInvariants(t *testing.T) {
	raw := readRepoFile(t, "Dockerfile")
	if strings.Contains(raw, `"--dev"`) || strings.Contains(raw, " --dev") {
		t.Fatalf("Dockerfile must not default to --dev mode")
	}
	if !strings.Contains(raw, "FROM --platform=$BUILDPLATFORM ") {
		t.Fatalf("Dockerfile builder stage must use --platform=$BUILDPLATFORM")
	}
	if !strings.Contains(raw, "AS control-plane") || !strings.Contains(raw, "AS runtime") {
		t.Fatalf("Dockerfile must define both control-plane and runtime stages")
	}
	if strings.Contains(raw, "config.prod.yaml") && strings.Contains(raw, `CMD ["server", "--config"`) {
		t.Fatalf("Dockerfile runtime default CMD must not load config.prod.yaml (firecracker/0.0.0.0:18081 mismatch)")
	}
	if !strings.Contains(raw, "-X github.com/evoregistry/evoregistry/internal/app.Version=${VERSION}") {
		t.Fatalf("Dockerfile must inject app.Version via ldflags")
	}
	if !strings.Contains(raw, "USER 65532:65532") {
		t.Fatalf("Dockerfile must run as UID:GID 65532:65532")
	}
	digestRe := regexp.MustCompile(`^FROM\s+(--platform=\$BUILDPLATFORM\s+)?\S+@sha256:[0-9a-f]{64}(\s+AS\s+\S+)?$`)
	fromCount := 0
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "FROM ") {
			fromCount++
			if !digestRe.MatchString(trimmed) {
				t.Errorf("FROM line must be pinned with @sha256 digest: %q", trimmed)
			}
		}
	}
	if fromCount != 3 {
		t.Fatalf("expected 3 FROM stages, got %d", fromCount)
	}

	dockerignore := readRepoFile(t, ".dockerignore")
	for _, entry := range []string{".git", "configs/config.dev.yaml", "*_test.go"} {
		if !strings.Contains(dockerignore, entry) {
			t.Errorf(".dockerignore missing entry %q", entry)
		}
	}
}

func TestH402ProdConfigComposeAndHelmInvariants(t *testing.T) {
	// 1. configs/config.prod.yaml
	t.Setenv("EVOREGISTRY_ADMIN_TOKEN", "prod-admin")
	t.Setenv("EVOREGISTRY_PG_DSN", "postgres://u:p@pg:5432/evo")
	t.Setenv("EVOREGISTRY_NATS_URL", "nats://nats:4222")
	prodRaw := readRepoFile(t, "configs/config.prod.yaml")
	for _, ghost := range []string{"enable_mcp_http", "capture_body_limit_bytes", "enable_vcr_for_writes", "redact_pii", "default_timeout_ms", "max_attempts", "cooldown_seconds"} {
		if strings.Contains(prodRaw, ghost) {
			t.Errorf("config.prod.yaml contains ghost unparsed key %q", ghost)
		}
	}
	prodCfg, err := config.LoadConfigFile(filepath.Join(repoRoot(t), "configs", "config.prod.yaml"))
	if err != nil {
		t.Fatalf("LoadConfigFile(config.prod.yaml) failed: %v", err)
	}
	if prodCfg.Mode != "production" || prodCfg.EnableConsole || prodCfg.AdminToken != "prod-admin" || prodCfg.DataDir != "/data/embedded" {
		t.Fatalf("unexpected prodCfg: %+v", prodCfg)
	}

	// 2. deployments/docker-compose.yml
	composeRaw := readRepoFile(t, "deployments/docker-compose.yml")
	if strings.Contains(composeRaw, "evoregistry:v4.0") || strings.Contains(composeRaw, "EVOREGISTRY_LLM_API_KEY") || strings.Contains(composeRaw, `"wget"`) {
		t.Fatalf("docker-compose.yml still contains legacy image tag, ghost LLM key, or wget healthcheck")
	}
	parsedCompose, err := config.ParseYAML(composeRaw)
	if err != nil {
		t.Fatalf("ParseYAML(docker-compose.yml) failed: %v", err)
	}
	composeRoot := parsedCompose.(map[string]any)
	networks := composeRoot["networks"].(map[string]any)
	internalNet := networks["internal_net"].(map[string]any)
	if isInt, _ := internalNet["internal"].(bool); !isInt {
		t.Fatalf("expected internal_net.internal == true")
	}
	services := composeRoot["services"].(map[string]any)
	cpServices := map[string]bool{"core": true, "telemetry": true, "darwin-worker": true}
	for _, svcName := range []string{"core", "runtime-pool", "gateway", "sandbox-runner", "telemetry", "darwin-worker"} {
		svc := services[svcName].(map[string]any)
		if ro, _ := svc["read_only"].(bool); !ro {
			t.Errorf("service %s must set read_only: true", svcName)
		}
		if _, ok := svc["tmpfs"]; !ok {
			t.Errorf("service %s must configure tmpfs", svcName)
		}
		if _, ok := svc["cap_drop"]; !ok {
			t.Errorf("service %s must configure cap_drop", svcName)
		}
		if _, ok := svc["security_opt"]; !ok {
			t.Errorf("service %s must configure security_opt", svcName)
		}
		if _, ok := svc["healthcheck"]; !ok {
			t.Errorf("service %s must configure healthcheck", svcName)
		}
		build := svc["build"].(map[string]any)
		if cpServices[svcName] {
			if build["target"] != "control-plane" {
				t.Errorf("service %s must use build.target control-plane, got %v", svcName, build["target"])
			}
			if !strings.HasPrefix(svc["image"].(string), "evoregistry-control-plane:") {
				t.Errorf("service %s must use evoregistry-control-plane image tag, got %v", svcName, svc["image"])
			}
		} else {
			if build["target"] != "runtime" {
				t.Errorf("service %s must use build.target runtime, got %v", svcName, build["target"])
			}
			if !strings.HasPrefix(svc["image"].(string), "evoregistry-runtime:") {
				t.Errorf("service %s must use evoregistry-runtime image tag, got %v", svcName, svc["image"])
			}
		}
		nets := svc["networks"].([]any)
		hasInternal := false
		for _, n := range nets {
			if n == "internal_net" {
				hasInternal = true
			}
		}
		if !hasInternal {
			t.Errorf("service %s must attach to internal_net, got %v", svcName, nets)
		}
		if svcName != "core" && svcName != "darwin-worker" {
			if len(nets) != 1 || nets[0] != "internal_net" {
				t.Errorf("service %s must be isolated strictly to internal_net, got %v", svcName, nets)
			}
		}
	}
	// Core must allow private webhook subscriptions from compose worker hosts
	coreCmdRaw := composeRaw
	if !strings.Contains(coreCmdRaw, "--allowed-subscribe-hosts") || !strings.Contains(coreCmdRaw, "--allow-private-subscribe") {
		t.Fatalf("docker-compose.yml core must configure --allowed-subscribe-hosts and --allow-private-subscribe")
	}

	// 3. Helm values.yaml
	valuesRaw := readRepoFile(t, "deployments/helm/evoregistry/values.yaml")
	parsedValues, err := config.ParseYAML(valuesRaw)
	if err != nil {
		t.Fatalf("ParseYAML(values.yaml) failed: %v", err)
	}
	values := parsedValues.(map[string]any)
	if _, hasGhostIngress := values["ingress"]; hasGhostIngress {
		t.Errorf("values.yaml should not contain ghost ingress block")
	}
	if _, hasGhostSandbox := values["sandbox"]; hasGhostSandbox {
		t.Errorf("values.yaml should not contain unused top-level sandbox block")
	}
	for _, reqKey := range []string{"controlPlaneImage", "persistence", "llm", "networkPolicy", "tmpVolumeSizeLimit"} {
		if _, ok := values[reqKey]; !ok {
			t.Errorf("values.yaml missing required key %q", reqKey)
		}
	}
	npValues := values["networkPolicy"].(map[string]any)
	for _, npKey := range []string{"metricsFrom", "dnsPort", "postgresPort", "natsPort", "otlpPorts", "runtimeEgressPorts", "llmEgressPorts"} {
		if _, ok := npValues[npKey]; !ok {
			t.Errorf("values.yaml networkPolicy missing key %q", npKey)
		}
	}

	// 4. Helm templates invariants
	helpersRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/_helpers.tpl")
	for _, fn := range []string{`define "evoregistry.image"`, `define "evoregistry.controlPlaneImage"`} {
		if !strings.Contains(helpersRaw, fn) {
			t.Errorf("_helpers.tpl missing %s", fn)
		}
	}

	cmRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/configmap.yaml")
	if strings.Contains(cmRaw, "\n    sandbox:") || !strings.Contains(cmRaw, "EVOREGISTRY_ADMIN_TOKEN") || !strings.Contains(cmRaw, "data_dir:") {
		t.Fatalf("configmap.yaml invariants failed:\n%s", cmRaw)
	}

	svcRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/service.yaml")
	for _, s := range []string{"{{ $fullname }}-runtime", "{{ $fullname }}-telemetry", "{{ $fullname }}-gateway", "{{ $fullname }}-sandbox", "{{ $fullname }}-worker"} {
		if !strings.Contains(svcRaw, s) {
			t.Errorf("service.yaml missing service %q", s)
		}
	}

	coreRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/deployment-core.yaml")
	for _, req := range []string{"--runtime-url", "--telemetry-url", "--data-dir", "--allowed-subscribe-hosts", "postgresql", "type: Recreate", `required "persistence.existingClaim`, "sizeLimit:", "EVOREGISTRY_ADMIN_TOKEN", "mountPath: /data"} {
		if !strings.Contains(coreRaw, req) {
			t.Errorf("deployment-core.yaml missing %q", req)
		}
	}

	hpaRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/hpa.yaml")
	pdbRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/pdb.yaml")
	if !strings.Contains(hpaRaw, `ne .Values.storage.driver "embedded"`) || !strings.Contains(pdbRaw, `ne .Values.storage.driver "embedded"`) {
		t.Errorf("hpa.yaml and pdb.yaml must disable themselves for embedded storage")
	}

	wkRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/deployment-workers.yaml")
	for _, req := range []string{"--target-core", "--egress-addr", "--microvm-backend", "--llm-provider", "--advertise-url", `and $useWebhook (ne $w.name "runtime")`, "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "sizeLimit:"} {
		if !strings.Contains(wkRaw, req) {
			t.Errorf("deployment-workers.yaml missing %q", req)
		}
	}

	npRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/networkpolicy.yaml")
	for _, comp := range []string{"-core", "-runtime", "-sandbox", "-gateway", "-telemetry", "-worker"} {
		if !strings.Contains(npRaw, "name: {{ $fullname }}"+comp) {
			t.Errorf("networkpolicy.yaml missing per-component policy %s", comp)
		}
	}
	for _, req := range []string{"metricsFrom", "postgresql", "dnsPort", "postgresPort", "natsPort", "otlpPorts", "runtimeEgressPorts", "llmEgressPorts"} {
		if !strings.Contains(npRaw, req) {
			t.Errorf("networkpolicy.yaml missing %q", req)
		}
	}
	// Ensure zero egress rules omit `to:` or pass empty `to: []`.
	for i, line := range strings.Split(npRaw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "- ports:") || trimmed == "to: []" {
			t.Errorf("networkpolicy.yaml line %d emits unrestricted egress selector: %q", i+1, trimmed)
		}
	}
}

func TestH403ReleaseWorkflowHardeningInvariants(t *testing.T) {
	raw := readRepoFile(t, ".github/workflows/release.yml")
	parsed, err := config.ParseYAML(raw)
	if err != nil {
		t.Fatalf("ParseYAML(release.yml) failed: %v", err)
	}
	root := parsed.(map[string]any)
	jobs := root["jobs"].(map[string]any)
	secJob := jobs["security-scan"].(map[string]any)
	steps := secJob["steps"].([]any)
	hasGovuln := false
	hasTrivyDigest := false
	hasFailClosedCheck := false
	trivyPinRe := regexp.MustCompile(`aquasec/trivy:[0-9.]+@sha256:[0-9a-f]{64}`)
	for _, st := range steps {
		sm := st.(map[string]any)
		runStr, _ := sm["run"].(string)
		if strings.Contains(runStr, "govulncheck") {
			hasGovuln = true
		}
		if trivyPinRe.MatchString(runStr) {
			hasTrivyDigest = true
		}
		if strings.Contains(runStr, "Fail-Closed|AdminToken") {
			hasFailClosedCheck = true
		}
	}
	if !hasGovuln || !hasTrivyDigest || !hasFailClosedCheck {
		t.Fatalf("release.yml security-scan incomplete: govuln=%v trivy=%v failClosed=%v", hasGovuln, hasTrivyDigest, hasFailClosedCheck)
	}

	helmJob := jobs["helm-package"].(map[string]any)
	helmSteps := helmJob["steps"].([]any)
	foundHelmUpload := false
	for _, st := range helmSteps {
		sm := st.(map[string]any)
		if withMap, ok := sm["with"].(map[string]any); ok {
			if withMap["path"] == "dist-helm/*" {
				foundHelmUpload = true
			}
		}
	}
	if !foundHelmUpload {
		t.Fatalf("release.yml helm-package must upload dist-helm/* so SHA256SUMS is included")
	}

	pinRe := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	usesCount := 0
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "uses:") {
			usesCount++
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "uses:"))
			if idx := strings.Index(val, "#"); idx >= 0 {
				val = strings.TrimSpace(val[:idx])
			}
			if !pinRe.MatchString(val) {
				t.Errorf("GitHub Action must be pinned to 40-char commit SHA: %q", trimmed)
			}
		}
	}
	if usesCount == 0 {
		t.Fatalf("expected at least one uses: directive in release.yml")
	}
}

func TestResolveConfigFromFlagsAllFlagsAndUsage(t *testing.T) {
	polFile := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(polFile, []byte("pipelines:\n  \"production/*\":\n    - trigger: io.evoregistry.artifact.draft_created.v1\n      plugin: custom_webhook\n      url: https://hooks.example.com/evo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := flag.NewFlagSet("all-flags", flag.ContinueOnError)
	rf := registerRuntimeFlags(fs)
	args := []string{
		"--policy", polFile,
		"--node-id", "n1",
		"--storage", "embedded",
		"--dsn", "postgres://u:p@h:5432/db",
		"--wal", "/tmp/w.wal",
		"--data-dir", "/tmp/data",
		"--event-bus", "webhook",
		"--nats-url", "nats://h:4222",
		"--nats-stream", "STR",
		"--webhook-endpoints", "https://a.example/hook, https://b.example/hook",
		"--executor", "microvm",
		"--container-engine", "podman",
		"--container-network", "evo-net",
		"--container-proxy-host", "host.containers.internal",
		"--microvm-backend", "wasmtime",
		"--firecracker-kernel", "/k",
		"--firecracker-rootfs", "/r",
		"--firecracker-snapshot", "/s",
		"--firecracker-memfile", "/m",
		"--firecracker-tap", "tap0",
		"--microvm-proxy-host", "10.0.0.1",
		"--wasmtime-bin", "/usr/bin/wasmtime",
		"--wasm-python-module", "/py.wasm",
		"--wasm-node-module", "/node.wasm",
		"--egress-addr", "127.0.0.1:18081",
		"--llm-provider", "openai",
		"--llm-model", "gpt-4o-mini",
		"--llm-base-url", "https://api.openai.com/v1",
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("parse all flags failed: %v", err)
	}
	cfg, _, err := resolveConfigFromFlags(fs, rf)
	if err != nil {
		t.Fatalf("resolveConfigFromFlags all flags failed: %v", err)
	}
	if cfg.NodeID != "n1" || cfg.StorageDriver != "embedded" || cfg.EventBusDriver != "webhook" ||
		len(cfg.EventBusWebhookURLs) != 2 || cfg.ExecutorMode != "microvm" || cfg.MicroVMBackend != "wasmtime" ||
		cfg.LLMProvider != "openai" || cfg.LLMModel != "gpt-4o-mini" || len(cfg.PolicyRules) != 1 {
		t.Fatalf("unexpected cfg from all flags: %+v", cfg)
	}
	printUsage()
}
