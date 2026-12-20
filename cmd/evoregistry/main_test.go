package main

import (
	"flag"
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

	called := false
	h := withNonSSEWriteTimeout(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}), 5*time.Second)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if !called || rec.Code != http.StatusOK {
		t.Fatalf("expected /v1/health served, called=%v code=%d", called, rec.Code)
	}

	called = false
	recSSE := httptest.NewRecorder()
	reqSSE := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	reqSSE.Header.Set("Accept", "text/event-stream")
	h.ServeHTTP(recSSE, reqSSE)
	if !called || recSSE.Code != http.StatusOK {
		t.Fatalf("expected SSE /mcp served, called=%v code=%d", called, recSSE.Code)
	}
}

func TestH401DockerfileHardeningInvariants(t *testing.T) {
	raw := readRepoFile(t, "Dockerfile")
	if strings.Contains(raw, `"--dev"`) || strings.Contains(raw, " --dev") {
		t.Fatalf("Dockerfile must not default to --dev mode")
	}
	if !strings.Contains(raw, "AS control-plane") || !strings.Contains(raw, "AS runtime") {
		t.Fatalf("Dockerfile must define both control-plane and runtime stages")
	}
	if !strings.Contains(raw, "-X github.com/evoregistry/evoregistry/internal/app.Version=${VERSION}") {
		t.Fatalf("Dockerfile must inject app.Version via ldflags")
	}
	if !strings.Contains(raw, "USER 65532:65532") {
		t.Fatalf("Dockerfile must run as UID:GID 65532:65532")
	}
	digestRe := regexp.MustCompile(`^FROM\s+\S+@sha256:[0-9a-f]{64}(\s+AS\s+\S+)?$`)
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
	if strings.Contains(composeRaw, "evoregistry:v4.0") || strings.Contains(composeRaw, "EVOREGISTRY_LLM_API_KEY") {
		t.Fatalf("docker-compose.yml still contains legacy image tag or ghost LLM key")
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
	for _, svcName := range []string{"core", "runtime-pool", "gateway", "sandbox-runner", "telemetry", "darwin-worker"} {
		svc := services[svcName].(map[string]any)
		if ro, _ := svc["read_only"].(bool); !ro {
			t.Errorf("service %s must set read_only: true", svcName)
		}
		if svc["image"] != "evoregistry:1.0.0" {
			t.Errorf("service %s must use image evoregistry:1.0.0, got %v", svcName, svc["image"])
		}
		if svcName != "core" && svcName != "darwin-worker" {
			nets := svc["networks"].([]any)
			if len(nets) != 1 || nets[0] != "internal_net" {
				t.Errorf("service %s must be isolated strictly to internal_net, got %v", svcName, nets)
			}
		}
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
	for _, reqKey := range []string{"controlPlaneImage", "persistence", "llm", "networkPolicy"} {
		if _, ok := values[reqKey]; !ok {
			t.Errorf("values.yaml missing required key %q", reqKey)
		}
	}

	// 4. Helm templates invariants
	cmRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/configmap.yaml")
	if strings.Contains(cmRaw, "\n    sandbox:") || !strings.Contains(cmRaw, "EVOREGISTRY_ADMIN_TOKEN") || !strings.Contains(cmRaw, "data_dir:") {
		t.Fatalf("configmap.yaml invariants failed:\n%s", cmRaw)
	}

	svcRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/service.yaml")
	for _, s := range []string{"{{ $fullname }}-runtime", "{{ $fullname }}-telemetry"} {
		if !strings.Contains(svcRaw, s) {
			t.Errorf("service.yaml missing service %q", s)
		}
	}

	coreRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/deployment-core.yaml")
	for _, req := range []string{"--runtime-url", "--telemetry-url", "--data-dir", "--nats-stream", "EVOREGISTRY_ADMIN_TOKEN", "mountPath: /data"} {
		if !strings.Contains(coreRaw, req) {
			t.Errorf("deployment-core.yaml missing %q", req)
		}
	}

	wkRaw := readRepoFile(t, "deployments/helm/evoregistry/templates/deployment-workers.yaml")
	for _, req := range []string{"--target-core", "--egress-addr", "--microvm-backend", "--llm-provider", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"} {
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
	// Ensure zero egress rules omit `to:` (which would open 0.0.0.0/0).
	for i, line := range strings.Split(npRaw, "\n") {
		if strings.TrimSpace(line) == "- ports:" {
			t.Errorf("networkpolicy.yaml line %d emits unrestricted '- ports:' without 'to:' selector", i+1)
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
	if _, ok := jobs["security-scan"]; !ok {
		t.Fatalf("release.yml missing security-scan job")
	}
	if !strings.Contains(raw, "govulncheck") {
		t.Fatalf("release.yml missing govulncheck step")
	}
	if !strings.Contains(raw, "path: dist-helm/*") {
		t.Fatalf("release.yml must upload dist-helm/* so SHA256SUMS is included")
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
