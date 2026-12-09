package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/config"
	"github.com/evoregistry/evoregistry/internal/darwin"
	"github.com/evoregistry/evoregistry/internal/mcp"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/telemetry"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

type meshTransport struct {
	mu       sync.RWMutex
	handlers map[string]http.Handler
}

func newMeshTransport() *meshTransport {
	return &meshTransport{handlers: make(map[string]http.Handler)}
}

func (m *meshTransport) register(host string, h http.Handler) {
	m.mu.Lock()
	m.handlers[host] = h
	m.mu.Unlock()
}

func (m *meshTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	m.mu.RLock()
	h := m.handlers[r.URL.Host]
	m.mu.RUnlock()
	if h == nil {
		return nil, http.ErrServerClosed
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

type clusterHarness struct {
	core      *CoreService
	runtime   *RuntimeService
	gateway   *GatewayService
	sandbox   *SandboxService
	telemetry *TelemetryService
	worker    *WorkerService
}

func setupSixServiceCluster(t *testing.T) *clusterHarness {
	t.Helper()
	mesh := newMeshTransport()
	httpClient := &http.Client{Timeout: 10 * time.Second, Transport: mesh}

	const (
		internalTok = "cluster-internal-secret"
		webhookSec  = "cluster-webhook-hmac"
	)

	cfg := config.DefaultDevConfig()
	cfg.Outbox.PollInterval = 40 * time.Millisecond

	rtSvc, err := NewRuntimeService(RuntimeServiceConfig{
		ExecutorMode:  "mock",
		InternalToken: internalTok,
	})
	if err != nil {
		t.Fatalf("NewRuntimeService: %v", err)
	}
	mesh.register("runtime.cluster", rtSvc.Handler())

	coreSvc, err := NewCoreService(CoreServiceConfig{
		Config:        cfg,
		InternalToken: internalTok,
		WebhookSecret: webhookSec,
		RuntimeURL:    "http://runtime.cluster",
		TelemetryURL:  "http://telemetry.cluster",
		SeedDemo:      true,
		HTTPClient:    httpClient,
	})
	if err != nil {
		t.Fatalf("NewCoreService: %v", err)
	}
	mesh.register("core.cluster", coreSvc.Handler())

	gwSvc, err := NewGatewayService(ComponentServiceConfig{
		TargetCore:    "http://core.cluster",
		AdvertiseURL:  "http://gateway.cluster/v1/events/ingest",
		InternalToken: internalTok,
		WebhookSecret: webhookSec,
		NodeID:        "gw-1",
		HTTPClient:    httpClient,
	})
	if err != nil {
		t.Fatalf("NewGatewayService: %v", err)
	}
	mesh.register("gateway.cluster", gwSvc.Handler())

	sbSvc, err := NewSandboxService(SandboxServiceConfig{
		ComponentServiceConfig: ComponentServiceConfig{
			TargetCore:    "http://core.cluster",
			AdvertiseURL:  "http://sandbox.cluster/v1/events/ingest",
			InternalToken: internalTok,
			WebhookSecret: webhookSec,
			NodeID:        "sb-1",
			HTTPClient:    httpClient,
		},
		DriverName: "mock",
	})
	if err != nil {
		t.Fatalf("NewSandboxService: %v", err)
	}
	mesh.register("sandbox.cluster", sbSvc.Handler())

	telSvc, err := NewTelemetryService(TelemetryServiceConfig{
		ComponentServiceConfig: ComponentServiceConfig{
			TargetCore:    "http://core.cluster",
			AdvertiseURL:  "http://telemetry.cluster/v1/events/ingest",
			InternalToken: internalTok,
			WebhookSecret: webhookSec,
			NodeID:        "tel-1",
			HTTPClient:    httpClient,
		},
		TelemetryConfig: telemetry.DefaultConfig(),
	})
	if err != nil {
		t.Fatalf("NewTelemetryService: %v", err)
	}
	mesh.register("telemetry.cluster", telSvc.Handler())

	wkSvc, err := NewWorkerService(WorkerServiceConfig{
		ComponentServiceConfig: ComponentServiceConfig{
			TargetCore:    "http://core.cluster",
			AdvertiseURL:  "http://worker.cluster/v1/events/ingest",
			InternalToken: internalTok,
			WebhookSecret: webhookSec,
			NodeID:        "wk-1",
			HTTPClient:    httpClient,
		},
		LLMProvider: "deterministic_local",
	})
	if err != nil {
		t.Fatalf("NewWorkerService: %v", err)
	}
	mesh.register("worker.cluster", wkSvc.Handler())

	t.Cleanup(func() {
		ctx := context.Background()
		_ = wkSvc.Close(ctx)
		_ = telSvc.Close(ctx)
		_ = sbSvc.Close(ctx)
		_ = gwSvc.Close(ctx)
		_ = coreSvc.Close(ctx)
		_ = rtSvc.Close(ctx)
	})

	return &clusterHarness{
		core:      coreSvc,
		runtime:   rtSvc,
		gateway:   gwSvc,
		sandbox:   sbSvc,
		telemetry: telSvc,
		worker:    wkSvc,
	}
}

func callMCPToolHTTP(t *testing.T, coreHandler http.Handler, id, aliasURI string, args map[string]any) mcp.RPCResponse {
	t.Helper()
	params, _ := json.Marshal(map[string]any{
		"name":      aliasURI,
		"arguments": args,
	})
	rpcReq := mcp.RPCRequest{
		JSONRPC: "2.0",
		ID:      id,
		Method:  "tools/call",
		Params:  params,
	}
	body, _ := json.Marshal(rpcReq)
	req := httptest.NewRequest(http.MethodPost, "http://core.cluster/mcp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	coreHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /mcp HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var resp mcp.RPCResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode mcp response: %v", err)
	}
	return resp
}

func TestSixServiceClusterSelfHealingAndAuth(t *testing.T) {
	c := setupSixServiceCluster(t)
	coreH := c.core.Handler()

	// 1. 内部端点未携带 Bearer Token 必须拒绝
	for _, tc := range []struct {
		h      http.Handler
		method string
		path   string
	}{
		{coreH, http.MethodGet, "/v1/internal/store/artifacts"},
		{c.runtime.Handler(), http.MethodPost, "/v1/execute"},
		{c.telemetry.Handler(), http.MethodPost, "/v1/telemetry/record"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		tc.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on %s %s without token, got %d", tc.method, tc.path, rec.Code)
		}
	}

	aliasURI := "tool:search_financial_report@stable"
	// 2. 正常基线调用通过 Core -> Runtime -> Telemetry
	okResp := callMCPToolHTTP(t, coreH, "ok-1", aliasURI, map[string]any{"ticker": "NVDA", "year": 2025})
	if okResp.Error != nil {
		t.Fatalf("baseline MCP call failed: %+v", okResp.Error)
	}

	// 3. 注入上游字段变更，触发 Runtime 失败 -> Telemetry 脱敏存快照 & 触发演化 -> Worker -> Gateway -> Sandbox
	c.runtime.LocalRunner.SetUpstreamSchemaV2Mode(true)
	c.sandbox.LocalRunner.SetUpstreamSchemaV2Mode(true)

	for i := 0; i < 4; i++ {
		_ = callMCPToolHTTP(t, coreH, "fail-"+string(rune('1'+i)), aliasURI, map[string]any{
			"ticker":  "NVDA",
			"year":    2025,
			"api_key": "sk-cluster-secret-0001",
		})
	}

	// 等待 Probation 路由生效
	deadline := time.Now().Add(3 * time.Second)
	var rt v1.AliasRoute
	for time.Now().Before(deadline) {
		var ok bool
		rt, ok = c.core.Store.GetRoute(aliasURI)
		if ok && rt.Mode == string(model.RouteModeProbation) && rt.CandidateHash != "" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if rt.Mode != string(model.RouteModeProbation) || rt.CandidateHash == "" {
		t.Fatalf("expected probation route after self-healing, got %+v", rt)
	}

	// 验证快照中的凭证已脱敏
	snaps := c.core.Store.ListSnapshots()
	if len(snaps) == 0 {
		t.Fatal("expected forensic snapshot recorded")
	}
	if snaps[0].InputPayload["api_key"] != "<REDACTED_SECRET>" {
		t.Fatalf("expected api_key redacted in snapshot, got %v", snaps[0].InputPayload["api_key"])
	}

	// 4. Probation 观察期连续成功 3 次自动晋升 @stable 并同步到 Core Router
	for i := 0; i < 3; i++ {
		r := callMCPToolHTTP(t, coreH, "heal-"+string(rune('1'+i)), aliasURI, map[string]any{"ticker": "NVDA", "year": 2025})
		if r.Error != nil {
			t.Fatalf("probation MCP call %d failed: %+v", i+1, r.Error)
		}
	}

	promotedRoute, _ := c.core.Store.GetRoute(aliasURI)
	if promotedRoute.Mode != string(model.RouteModeDirect) || promotedRoute.PrimaryHash != rt.CandidateHash {
		t.Fatalf("expected auto-promoted direct route to %s, got %+v", rt.CandidateHash, promotedRoute)
	}
	dec, err := c.core.Router.Resolve(aliasURI)
	if err != nil || dec.TargetHash != rt.CandidateHash {
		t.Fatalf("expected Core Router snapshot synced to %s, got dec=%+v err=%v", rt.CandidateHash, dec, err)
	}
}

func TestSixServiceClusterThreeStrikeQuarantine(t *testing.T) {
	c := setupSixServiceCluster(t)
	coreH := c.core.Handler()

	detProv, ok := c.worker.Provider.(*darwin.DeterministicRepairProvider)
	if !ok {
		t.Fatal("expected DeterministicRepairProvider")
	}
	detProv.SetForceUnsafe(true)
	c.runtime.LocalRunner.SetUpstreamSchemaV2Mode(true)

	aliasURI := "tool:search_financial_report@stable"
	for i := 0; i < 4; i++ {
		_ = callMCPToolHTTP(t, coreH, "q-"+string(rune('1'+i)), aliasURI, map[string]any{"ticker": "AAPL", "year": 2025})
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rt, ok := c.core.Store.GetRoute(aliasURI)
		runs := c.core.Store.ListEvolutionRuns()
		if ok && rt.Mode == string(model.RouteModeQuarantinedOpen) && len(runs) > 0 && runs[0].State == string(model.RunQuarantined) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected 3-strike quarantine in 6-service cluster, routes=%+v runs=%+v", c.core.Store.ListRoutes(), c.core.Store.ListEvolutionRuns())
}
