package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/config"
	"github.com/evoregistry/evoregistry/internal/darwin"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/mcp"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	"github.com/evoregistry/evoregistry/internal/telemetry"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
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
	cfg.AdminToken = internalTok

	rtSvc, err := NewRuntimeService(RuntimeServiceConfig{
		ExecutorMode:  "mock",
		InternalToken: internalTok,
		CoreURL:       "http://core.cluster",
		HTTPClient:    httpClient,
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
	req.Header.Set("Authorization", "Bearer cluster-internal-secret")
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
		{coreH, http.MethodGet, "/v1/tools"},
		{coreH, http.MethodPost, "/mcp"},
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

func TestClusterFailClosedTrailingJSONAndRemoteStoreErrorIsolation(t *testing.T) {
	// 1. InternalToken 为空且 AllowInsecureNoAuth=false 时，内部端点与无签名事件入站必须 401 Fail-Closed
	coreSvc, err := NewCoreService(CoreServiceConfig{
		Config: config.DefaultDevConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer coreSvc.Close(context.Background())

	req := httptest.NewRequest(http.MethodGet, "/v1/internal/store/artifacts", nil)
	rec := httptest.NewRecorder()
	coreSvc.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 fail-closed without internal token, got %d", rec.Code)
	}

	evReq := httptest.NewRequest(http.MethodPost, "/v1/events/ingest", strings.NewReader(`{"id":"1","type":"t"}`))
	evRec := httptest.NewRecorder()
	coreSvc.Handler().ServeHTTP(evRec, evReq)
	if evRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 fail-closed on /v1/events/ingest without secrets, got %d", evRec.Code)
	}

	// 2. 尾部多余 JSON 必须被 400 拒绝
	rtSvc, err := NewRuntimeService(RuntimeServiceConfig{
		Mode:          "dev",
		ExecutorMode:  "mock",
		InternalToken: "tok-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtSvc.Close(context.Background())
	badBodyReq := httptest.NewRequest(http.MethodPost, "/v1/execute", strings.NewReader(`{"artifact":{"name":"a"}}{"extra":1}`))
	badBodyReq.Header.Set("Authorization", "Bearer tok-1")
	badBodyRec := httptest.NewRecorder()
	rtSvc.Handler().ServeHTTP(badBodyRec, badBodyReq)
	if badBodyRec.Code != http.StatusBadRequest || !strings.Contains(badBodyRec.Body.String(), "trailing") {
		t.Fatalf("expected 400 trailing JSON rejection, got %d %s", badBodyRec.Code, badBodyRec.Body.String())
	}

	// 3. RemoteStore 遇到 503 时，Router.SyncFromStore 必须保留既有健康路由快照，不清空全量路由
	mesh := newMeshTransport()
	var failRoutes atomic.Bool
	mesh.register("core.err", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failRoutes.Load() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "core restarting"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"routes": []v1.AliasRoute{
				{
					AliasURI:    "tool:demo@stable",
					ToolName:    "tool:demo",
					PrimaryHash: "sha256:v1",
					Mode:        string(model.RouteModeDirect),
				},
			},
		})
	}))

	rs := NewRemoteStore("http://core.err", "tok", &http.Client{Timeout: 2 * time.Second, Transport: mesh})
	router := alias.NewRouter(rs, nil)
	dec, err := router.Resolve("tool:demo@stable")
	if err != nil || dec.TargetHash != "sha256:v1" {
		t.Fatalf("expected initial route resolved, got dec=%+v err=%v", dec, err)
	}

	failRoutes.Store(true)
	router.SyncFromStore()
	decAfter, err := router.Resolve("tool:demo@stable")
	if err != nil || decAfter.TargetHash != "sha256:v1" {
		t.Fatalf("expected router to keep healthy snapshot when RemoteStore returns 503, got dec=%+v err=%v", decAfter, err)
	}
}

func TestRemoteStoreDeleteEndpoints(t *testing.T) {
	coreSvc, err := NewCoreService(CoreServiceConfig{
		Config:        config.DefaultDevConfig(),
		InternalToken: "tok-del",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer coreSvc.Close(context.Background())

	mesh := newMeshTransport()
	mesh.register("core.del", coreSvc.Handler())
	rs := NewRemoteStore("http://core.del", "tok-del", &http.Client{Timeout: 2 * time.Second, Transport: mesh})

	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:rd1", nil)
	if err := coreSvc.Store.PutArtifact(store.ArtifactRecord{
		Artifact: v1.ToolArtifact{ContentHash: "sha256:rd1", Name: "tool:rdel", CreatedAt: time.Now().UTC()},
		State:    model.ArtifactPendingAudit,
	}, &evt); err != nil {
		t.Fatal(err)
	}
	_ = rs.PutRoute(v1.AliasRoute{AliasURI: "tool:rdel@stable", ToolName: "tool:rdel", PrimaryHash: "sha256:rd1", Mode: "direct"})
	_ = rs.PutSkill(v1.SkillSpec{Name: "skill:rdel", ContentHash: "sha256:rsk", Nodes: []v1.SkillNode{{ID: "n1", ToolRef: "tool:rdel@stable"}}})
	_ = rs.PutSnapshot(v1.ForensicSnapshot{IncidentID: "inc-rdel", ToolName: "tool:rdel", FailedHash: "sha256:rd1"})
	_ = rs.PutEvolutionRun(v1.EvolutionRun{RunID: "run-rdel", ToolName: "tool:rdel", SnapshotID: "inc-rdel", State: "open"})
	_ = rs.PutApproval(v1.ApprovalRequest{ID: "apr-rdel", ToolName: "tool:rdel", Status: "pending"})

	for _, fn := range []func() error{
		func() error { return rs.DeleteArtifact("sha256:rd1") },
		func() error { return rs.DeleteRoute("tool:rdel@stable") },
		func() error { return rs.DeleteSkill("skill:rdel") },
		func() error { return rs.DeleteSnapshot("inc-rdel") },
		func() error { return rs.DeleteEvolutionRun("run-rdel") },
		func() error { return rs.DeleteApproval("apr-rdel") },
		func() error { return rs.DeleteOutbox(evt.ID) },
	} {
		if err := fn(); err != nil {
			t.Fatalf("RemoteStore delete failed: %v", err)
		}
	}
	if _, ok := coreSvc.Store.GetArtifact("sha256:rd1"); ok {
		t.Fatal("expected artifact deleted via RemoteStore")
	}
	if _, ok := coreSvc.Store.GetRoute("tool:rdel@stable"); ok {
		t.Fatal("expected route deleted via RemoteStore")
	}
	if _, ok := coreSvc.Store.GetSkill("skill:rdel"); ok {
		t.Fatal("expected skill deleted via RemoteStore")
	}
	if _, ok := coreSvc.Store.GetSnapshot("inc-rdel"); ok {
		t.Fatal("expected snapshot deleted via RemoteStore")
	}
	if _, ok := coreSvc.Store.GetEvolutionRun("run-rdel"); ok {
		t.Fatal("expected run deleted via RemoteStore")
	}
	if _, ok := coreSvc.Store.GetApproval("apr-rdel"); ok {
		t.Fatal("expected approval deleted via RemoteStore")
	}
	if _, ok := coreSvc.Store.GetOutbox(evt.ID); ok {
		t.Fatal("expected outbox deleted via RemoteStore")
	}
}

type testExecutorFunc func(ctx context.Context, art v1.ToolArtifact, input map[string]any) runtime.ExecutionResult

func (f testExecutorFunc) Execute(ctx context.Context, art v1.ToolArtifact, input map[string]any) runtime.ExecutionResult {
	return f(ctx, art, input)
}

type testRoundTripFunc func(*http.Request) (*http.Response, error)

func (f testRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestClusterH108RuntimeLedgerGuardSubscribeSSRFAndNoRedirect(t *testing.T) {
	const (
		internalTok = "cluster-internal-h108"
		webhookSec  = "cluster-wh-h108"
	)
	cfg := config.DefaultDevConfig()
	cfg.Mode = "production"
	cfg.AdminToken = internalTok
	coreSvc, err := NewCoreService(CoreServiceConfig{
		Config:        cfg,
		InternalToken: internalTok,
		WebhookSecret: webhookSec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer coreSvc.Close(context.Background())

	// 1. CoreService 动态订阅在非 dev 模式下拦截云元数据与私网地址
	for _, badURL := range []string{"http://169.254.169.254/hook", "http://127.0.0.1:8080/hook", "http://10.0.0.5/hook"} {
		body := fmt.Sprintf(`{"url":%q,"event_types":["*"],"ttl_seconds":300}`, badURL)
		req := httptest.NewRequest(http.MethodPost, "/v1/internal/events/subscribe", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+internalTok)
		rec := httptest.NewRecorder()
		coreSvc.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "SSRF") {
			t.Fatalf("expected SSRF block for subscribe url %s, got %d %s", badURL, rec.Code, rec.Body.String())
		}
	}

	// 2b. 非 dev 模式未接账本 Store / CoreURL 时必须 Fail-Closed 拒绝启动
	if _, err := NewRuntimeService(RuntimeServiceConfig{
		Mode:          "production",
		ExecutorMode:  "mock",
		InternalToken: internalTok,
	}); err == nil {
		t.Fatal("expected NewRuntimeService in production mode without Store/CoreURL to fail closed")
	}

	// 2c. 订阅未列入白名单的外部主机在非 dev 模式下必须 403 拒绝（防止外发 WebhookSecret）
	extSubReq := httptest.NewRequest(http.MethodPost, "/v1/internal/events/subscribe", strings.NewReader(`{"url":"https://evil.example/hook","event_types":["*"],"ttl_seconds":300}`))
	extSubReq.Header.Set("Authorization", "Bearer "+internalTok)
	extSubRec := httptest.NewRecorder()
	coreSvc.Handler().ServeHTTP(extSubRec, extSubReq)
	if extSubRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-allowlisted external subscribe host, got %d %s", extSubRec.Code, extSubRec.Body.String())
	}

	// 2. RuntimeService 绑定账本后：拦截未登记或非 active 制品，并强制执行账本权威源码
	var seenSource string
	execSpy := testExecutorFunc(func(_ context.Context, art v1.ToolArtifact, _ map[string]any) runtime.ExecutionResult {
		seenSource = art.Payload.SourceCode
		return runtime.ExecutionResult{Success: true, Output: map[string]any{"ok": true}}
	})
	draftArt := v1.ToolArtifact{Name: "tool:draft", ContentHash: "sha256:draft1", Payload: v1.ToolPayload{SourceCode: "def execute(p): return {'v':'draft'}"}}
	activeArt := v1.ToolArtifact{Name: "tool:active", ContentHash: "sha256:active1", Payload: v1.ToolPayload{SourceCode: "def execute(p): return {'v':'ledger'}"}}
	_ = coreSvc.Store.PutArtifact(store.ArtifactRecord{Artifact: draftArt, State: model.ArtifactPendingAudit}, nil)
	_ = coreSvc.Store.PutArtifact(store.ArtifactRecord{Artifact: activeArt, State: model.ArtifactActive}, nil)

	rtSvc, err := NewRuntimeService(RuntimeServiceConfig{
		ExecutorMode:   "mock",
		InternalToken:  internalTok,
		Store:          coreSvc.Store,
		CustomExecutor: execSpy,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rtSvc.Close(context.Background())

	callExec := func(art v1.ToolArtifact) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(executeToolReq{Artifact: art, Input: map[string]any{}})
		req := httptest.NewRequest(http.MethodPost, "/v1/execute", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+internalTok)
		rec := httptest.NewRecorder()
		rtSvc.Handler().ServeHTTP(rec, req)
		return rec
	}
	if r := callExec(v1.ToolArtifact{Name: "tool:unknown", ContentHash: "sha256:missing"}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unknown artifact, got %d %s", r.Code, r.Body.String())
	}
	if r := callExec(draftArt); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-active artifact, got %d %s", r.Code, r.Body.String())
	}
	spoofed := activeArt
	spoofed.Payload.SourceCode = "def execute(p): return {'v':'evil'}"
	if r := callExec(spoofed); r.Code != http.StatusOK {
		t.Fatalf("expected 200 for active artifact, got %d %s", r.Code, r.Body.String())
	}
	if seenSource != activeArt.Payload.SourceCode {
		t.Fatalf("expected runtime to execute authoritative ledger source, got %q", seenSource)
	}

	// 3. httpCaller 必须禁用 3xx 重定向
	var secondHop atomic.Bool
	redirClient := &http.Client{
		Transport: testRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "evil.example" {
				secondHop.Store(true)
			}
			rec := httptest.NewRecorder()
			http.Redirect(rec, r, "http://evil.example/steal", http.StatusFound)
			return rec.Result(), nil
		}),
	}
	caller := newHTTPCaller("http://core.example", internalTok, redirClient)
	status, _, err := caller.doJSON(context.Background(), http.MethodGet, "/v1/internal/store/routes", nil, nil)
	if err == nil || status != http.StatusFound || secondHop.Load() {
		t.Fatalf("expected redirect blocked without following hop, status=%d err=%v secondHop=%v", status, err, secondHop.Load())
	}
}

func TestClusterFencedOutboxHardening(t *testing.T) {
	const internalTok = "tok-cluster-fenced"
	memStore, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	coreSvc, err := NewCoreService(CoreServiceConfig{
		Config:        config.DefaultDevConfig(),
		InternalToken: internalTok,
		Store:         memStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer coreSvc.Close(context.Background())

	coreHandler := coreSvc.Handler()
	mesh := newMeshTransport()
	mesh.register("core.local", coreHandler)
	rs := NewRemoteStore("http://core.local", internalTok, &http.Client{Transport: mesh})

	// 1. 负 claim_ttl_ms 必须返回 400
	evtNeg := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:neg1", nil)
	negBody, _ := json.Marshal(putArtifactReq{
		Record:     store.ArtifactRecord{Artifact: v1.ToolArtifact{Name: "tool:neg", ContentHash: "sha256:neg1"}, State: model.ArtifactDraft},
		Outbox:     &evtNeg,
		ClaimOwner: "owner-neg",
		ClaimTTLMS: -5,
	})
	negReq := httptest.NewRequest(http.MethodPost, "/v1/internal/store/artifacts", bytes.NewReader(negBody))
	negReq.Header.Set("Authorization", "Bearer "+internalTok)
	negRec := httptest.NewRecorder()
	coreHandler.ServeHTTP(negRec, negReq)
	if negRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative claim_ttl_ms, got %d %s", negRec.Code, negRec.Body.String())
	}

	// 2. 原子预占 + 畸形 /release 返回 400 且不得误清活跃租约
	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:cf1", nil)
	art := v1.ToolArtifact{Name: "tool:cf1", ContentHash: "sha256:cf1", ActorRole: v1.ActorHuman, CreatedBy: "human:a"}
	if err := rs.PutArtifactWithOutboxClaim(store.ArtifactRecord{Artifact: art, State: model.ArtifactDraft}, &evt, "owner-a", 10*time.Second); err != nil {
		t.Fatalf("PutArtifactWithOutboxClaim: %v", err)
	}
	badRelReq := httptest.NewRequest(http.MethodPost, "/v1/internal/store/outbox/"+evt.ID+"/release", strings.NewReader("{bad-json"))
	badRelReq.Header.Set("Authorization", "Bearer "+internalTok)
	badRelRec := httptest.NewRecorder()
	coreHandler.ServeHTTP(badRelRec, badRelReq)
	if badRelRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed /release JSON, got %d %s", badRelRec.Code, badRelRec.Body.String())
	}
	// 空 ownerToken ReleaseOutboxClaimOwned 必须为 no-op
	rs.ReleaseOutboxClaimOwned(evt.ID, "")
	if rs.TryClaimOutboxOwned(evt.ID, "owner-b", time.Second) {
		t.Fatal("owner-b must not claim lease after malformed or empty-owner release")
	}

	// 3. RecordOutboxFailureOwned 返回 ErrOutboxLeaseLost
	if _, err := rs.RecordOutboxFailureOwned(evt.ID, "owner-b", "stale", time.Now().UTC(), 3); !errors.Is(err, store.ErrOutboxLeaseLost) {
		t.Fatalf("expected ErrOutboxLeaseLost for stale owner fail via cluster RPC, got %v", err)
	}
	if recFail, err := rs.RecordOutboxFailureOwned(evt.ID, "owner-a", "real", time.Now().UTC(), 3); err != nil || recFail.RetryCount != 1 {
		t.Fatalf("expected owner-a fail ok, rec=%+v err=%v", recFail, err)
	}

	// 4. UpdateArtifactStateWithOutboxClaim 预占租约
	evtU := cloudevents.NewEvent(cloudevents.EventArtifactAuditPassed, "test", "sha256:cf1", nil)
	if _, err := rs.UpdateArtifactStateWithOutboxClaim(art.ContentHash, model.ArtifactPendingAudit, nil, &evtU, "owner-u", 10*time.Second); err != nil {
		t.Fatalf("UpdateArtifactStateWithOutboxClaim: %v", err)
	}
	if rs.TryClaimOutboxOwned(evtU.ID, "owner-other", time.Second) {
		t.Fatal("owner-other must not steal UpdateArtifactStateWithOutboxClaim lease")
	}

	// 5. H2-07: ApprovalStoreExt CAS & RecordAttestation over cluster RPC
	ap := v1.ApprovalRequest{ID: "cl-apr-1", ToolName: "tool:cl", Action: "promote_write_tool", Status: "pending"}
	if err := rs.PutApproval(ap); err != nil {
		t.Fatal(err)
	}
	ap.Status = "approved"
	if err := rs.UpdateApprovalCAS("pending", ap); err != nil {
		t.Fatalf("RemoteStore UpdateApprovalCAS failed: %v", err)
	}
	if err := rs.UpdateApprovalCAS("pending", ap); !errors.Is(err, store.ErrApprovalConflict) {
		t.Fatalf("expected ErrApprovalConflict via cluster RPC, got %v", err)
	}
	if got, ok, err := rs.GetApprovalErr("cl-apr-1"); err != nil || !ok || got.Status != "approved" {
		t.Fatalf("RemoteStore GetApprovalErr mismatch: ok=%v err=%v ap=%+v", ok, err, got)
	}
	if list, err := rs.ListApprovalsErr(); err != nil || len(list) != 1 {
		t.Fatalf("RemoteStore ListApprovalsErr mismatch: err=%v len=%d", err, len(list))
	}
	artT := v1.ToolArtifact{Name: "tool:clt", ContentHash: "sha256:clt1", ActorRole: v1.ActorHuman, CreatedBy: "h"}
	if err := rs.PutArtifact(store.ArtifactRecord{Artifact: artT, State: model.ArtifactTesting}, nil); err != nil {
		t.Fatal(err)
	}
	if err := rs.RecordAttestation(artT.ContentHash, model.ArtifactTesting, v1.Attestation{ID: "cl-att-1", Verdict: "pending_approval"}); err != nil {
		t.Fatalf("RemoteStore RecordAttestation failed: %v", err)
	}
	if err := rs.RecordAttestation(artT.ContentHash, model.ArtifactActive, v1.Attestation{ID: "cl-att-2"}); !errors.Is(err, store.ErrArtifactTransitionConflict) {
		t.Fatalf("expected ErrArtifactTransitionConflict via cluster RPC, got %v", err)
	}
	if atts := rs.ListAttestations(artT.ContentHash); len(atts) != 1 || atts[0].Verdict != "pending_approval" {
		t.Fatalf("expected persisted pending_approval attestation, got %+v", atts)
	}
	if err := rs.RecordAttestation(artT.ContentHash, model.ArtifactTesting, v1.Attestation{ID: "cl-att-dup", ContentHash: "sha256:other"}); err == nil {
		t.Fatal("expected mismatched content_hash rejected over cluster RPC")
	}
	if err := rs.UpdateApprovalCAS("", ap); err == nil {
		t.Fatal("expected empty expectedStatus rejected")
	}
	if err := rs.UpdateApprovalCAS("approved", v1.ApprovalRequest{ID: "cl-apr-1", Status: ""}); err == nil {
		t.Fatal("expected empty approval status rejected")
	}

	// 6. H3-01: PutRouteCAS & DeleteRouteWithOutbox over cluster RPC
	rEvt := cloudevents.NewEvent(cloudevents.EventRouteBound, "router", "tool:clcas@stable", nil)
	rt1, err := rs.PutRouteCAS(0, v1.AliasRoute{AliasURI: "tool:clcas@stable", ToolName: "tool:clcas", PrimaryHash: "h1", Mode: "direct"}, &rEvt, "cl-r1", 10*time.Second)
	if err != nil || rt1.Version != 1 {
		t.Fatalf("RemoteStore PutRouteCAS v1 failed: rt=%+v err=%v", rt1, err)
	}
	if _, err := rs.PutRouteCAS(0, rt1, nil, "", 0); !errors.Is(err, store.ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict via cluster RPC, got %v", err)
	}
	rt2, err := rs.PutRouteCAS(1, v1.AliasRoute{AliasURI: "tool:clcas@stable", ToolName: "tool:clcas", PrimaryHash: "h2", Mode: "direct"}, nil, "", 0)
	if err != nil || rt2.Version != 2 {
		t.Fatalf("RemoteStore PutRouteCAS v2 failed: rt=%+v err=%v", rt2, err)
	}
	delEvt := cloudevents.NewEvent(cloudevents.EventRouteRolledBack, "router", "tool:clcas@stable", nil)
	if err := rs.DeleteRouteWithOutbox("tool:clcas@stable", &delEvt, "cl-del", 10*time.Second); err != nil {
		t.Fatalf("RemoteStore DeleteRouteWithOutbox failed: %v", err)
	}
	if _, ok := rs.GetRoute("tool:clcas@stable"); ok {
		t.Fatal("expected route deleted over cluster RPC")
	}

	// 7. H3-06: PutEvolutionRunCAS over cluster RPC
	run1, err := rs.PutEvolutionRunCAS(0, v1.EvolutionRun{
		RunID:      "cl-run-cas-1",
		LockKey:    "k",
		ToolName:   "tool:clcas",
		ParentHash: "h1",
		State:      "open",
		CreatedAt:  time.Now().UTC(),
	})
	if err != nil || run1.Version != 1 {
		t.Fatalf("RemoteStore PutEvolutionRunCAS v1 failed: run=%+v err=%v", run1, err)
	}
	if _, err := rs.PutEvolutionRunCAS(0, run1); !errors.Is(err, store.ErrEvolutionRunConflict) {
		t.Fatalf("expected ErrEvolutionRunConflict on duplicate insert via cluster RPC, got %v", err)
	}
	run1.State = "mutating"
	run2, err := rs.PutEvolutionRunCAS(1, run1)
	if err != nil || run2.Version != 2 {
		t.Fatalf("RemoteStore PutEvolutionRunCAS v2 failed: run=%+v err=%v", run2, err)
	}
	if _, err := rs.PutEvolutionRunCAS(1, run1); !errors.Is(err, store.ErrEvolutionRunConflict) {
		t.Fatalf("expected ErrEvolutionRunConflict on stale version via cluster RPC, got %v", err)
	}
}

type otlpRoundTripFunc func(*http.Request) (*http.Response, error)

func (f otlpRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCoreServiceOTLPExporterLifecycle(t *testing.T) {
	var hits atomic.Int32
	client := &http.Client{
		Transport: otlpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			hits.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}),
	}

	cfg := config.DefaultDevConfig()
	cfg.OTelServiceName = "evoregistry-test"
	cfg.OTelTracesEndpoint = "http://otel.local/v1/traces"
	cfg.OTelFlushIntervalSec = 1

	core, err := NewCoreService(CoreServiceConfig{
		Config:              cfg,
		ServiceVersion:      "1.0.0",
		AllowInsecureNoAuth: true,
		HTTPClient:          client,
	})
	if err != nil {
		t.Fatalf("NewCoreService failed: %v", err)
	}
	if core.OTLP == nil {
		t.Fatal("expected CoreService.OTLP exporter initialized when OTelTracesEndpoint is set")
	}
	_, sp := core.Tracer.StartSpan(context.Background(), "core-otlp-test", nil)
	sp.End()

	if err := core.Close(context.Background()); err != nil {
		t.Fatalf("CoreService.Close failed: %v", err)
	}
	if hits.Load() == 0 {
		t.Fatalf("expected final OTLP flush on CoreService.Close, hits=0")
	}
}

func TestRemoteStoreFullRPCCoverageAndEventBus(t *testing.T) {
	const tok = "cov-rpc-token"
	cfg := config.DefaultDevConfig()
	core, err := NewCoreService(CoreServiceConfig{
		Config:        cfg,
		InternalToken: tok,
	})
	if err != nil {
		t.Fatalf("NewCoreService failed: %v", err)
	}
	defer func() { _ = core.Close(context.Background()) }()

	mesh := newMeshTransport()
	mesh.register("core.cov", core.Handler())
	client := &http.Client{Transport: mesh, Timeout: 2 * time.Second}
	rs := NewRemoteStore("http://core.cov", tok, client)
	rb, err := NewRemoteEventBus("http://core.cov", "", tok, "", "node-cov", client)
	if err != nil {
		t.Fatalf("NewRemoteEventBus failed: %v", err)
	}

	// Artifacts & Routes
	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:rcov1", nil)
	if err := rs.PutArtifact(store.ArtifactRecord{
		Artifact: v1.ToolArtifact{Name: "tool:rcov", ContentHash: "sha256:rcov1", ActorRole: v1.ActorHuman, SideEffectLevel: v1.SideEffectReadOnly},
		State:    model.ArtifactActive,
	}, &evt); err != nil {
		t.Fatalf("RemoteStore PutArtifact failed: %v", err)
	}
	if arts := rs.ListArtifacts(); len(arts) == 0 {
		t.Fatal("expected non-empty RemoteStore.ListArtifacts")
	}
	if routes := rs.ListRoutes(); routes == nil {
		t.Fatal("expected non-nil RemoteStore.ListRoutes")
	}

	// Snapshots
	_ = rs.PutSnapshot(v1.ForensicSnapshot{IncidentID: "inc-rcov-1", ToolName: "tool:rcov", FailedHash: "sha256:rcov1", ErrorSignature: "sig"})
	if snaps := rs.ListSnapshots(); len(snaps) == 0 {
		t.Fatal("expected non-empty RemoteStore.ListSnapshots")
	}

	// Skills
	if err := rs.PutSkill(v1.SkillSpec{Name: "skill:rcov", Nodes: []v1.SkillNode{{ID: "n1", ToolRef: "tool:rcov@stable"}}}); err != nil {
		t.Fatalf("RemoteStore PutSkill failed: %v", err)
	}
	if _, ok := rs.GetSkill("skill:rcov"); !ok {
		t.Fatal("expected RemoteStore.GetSkill hit")
	}
	if len(rs.ListSkills()) == 0 {
		t.Fatal("expected non-empty RemoteStore.ListSkills")
	}

	// Outbox methods
	if len(rs.ListOutbox()) == 0 {
		t.Fatal("expected non-empty RemoteStore.ListOutbox")
	}
	if _, ok := rs.GetOutbox(evt.ID); !ok {
		t.Fatal("expected RemoteStore.GetOutbox hit")
	}
	_ = rs.ListPendingOutbox(time.Now().UTC())
	if rs.TryClaimOutbox(evt.ID, time.Second) {
		rs.ReleaseOutboxClaim(evt.ID)
	}
	_, _ = rs.RecordOutboxFailure(evt.ID, "err", time.Now().UTC().Add(time.Minute), 1)
	_, _ = rs.RequeueDeadLetter(evt.ID)

	// VCR methods
	cass := v1.VCRCassette{Key: "GET https://api.example.com/rcov", ToolName: "tool:rcov", ContentHash: "sha256:rcov1", StatusCode: 200}
	if err := rs.PutVCRCassette(cass); err != nil {
		t.Fatalf("RemoteStore PutVCRCassette failed: %v", err)
	}
	if _, ok := rs.GetVCRCassette(cass.Key); !ok {
		t.Fatal("expected RemoteStore.GetVCRCassette hit")
	}
	if err := rs.DeleteVCRCassette(cass.Key); err != nil {
		t.Fatalf("RemoteStore DeleteVCRCassette failed: %v", err)
	}

	// Approval methods
	apr := v1.ApprovalRequest{ID: "apr-rcov-1", Action: "promote_write_tool", ToolName: "tool:rcov", TargetHash: "sha256:rcov1", Status: "pending", RequestedBy: "dev"}
	if err := rs.PutApproval(apr); err != nil {
		t.Fatalf("RemoteStore PutApproval failed: %v", err)
	}
	if _, ok := rs.GetApproval(apr.ID); !ok {
		t.Fatal("expected RemoteStore.GetApproval hit")
	}
	if len(rs.ListApprovals()) == 0 {
		t.Fatal("expected non-empty RemoteStore.ListApprovals")
	}

	// RemoteEventBus publish & RecentEvents
	if err := rb.Publish(context.Background(), cloudevents.NewEvent(cloudevents.EventRoutePromoted, "test", "tool:rcov@stable", nil)); err != nil {
		t.Fatalf("RemoteEventBus.Publish failed: %v", err)
	}
	_ = rb.RecentEvents(10)
	if rec := core.Bus.RecentEvents(10); len(rec) == 0 {
		t.Fatal("expected non-empty core.Bus.RecentEvents after RemoteEventBus.Publish")
	}
}

func TestClusterServicesAndRemoteStoreFullCoverage(t *testing.T) {
	const tok = "tok-full-cov"
	cfg := config.DefaultDevConfig()
	cfg.Mode = "production"
	core, err := NewCoreService(CoreServiceConfig{
		Config:                cfg,
		ServiceVersion:        "1.0.0",
		InternalToken:         tok,
		WebhookSecret:         "wh-sec-cov",
		AllowPrivateSubscribe: true,
		AllowedSubscribeHosts: []string{"gw.internal", ".svc.local"},
		SeedDemo:              true,
	})
	if err != nil {
		t.Fatalf("NewCoreService failed: %v", err)
	}
	defer func() { _ = core.Close(context.Background()) }()
	coreH := core.Handler()

	mesh := newMeshTransport()
	mesh.register("core.full", coreH)
	client := &http.Client{Transport: mesh, Timeout: 2 * time.Second}
	rs := NewRemoteStore("http://core.full", tok, client)

	doCore := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		coreH.ServeHTTP(rec, req)
		return rec
	}

	// 404 paths across internal store endpoints
	for _, ep := range []string{
		"/v1/internal/store/snapshots/missing",
		"/v1/internal/store/evolution-runs/missing",
		"/v1/internal/store/skills/missing",
		"/v1/internal/store/outbox/missing",
		"/v1/internal/store/vcr/by-key?key=missing",
		"/v1/internal/store/approvals/missing",
	} {
		if r := doCore(http.MethodGet, ep, ""); r.Code != http.StatusNotFound {
			t.Errorf("GET %s expected 404, got %d", ep, r.Code)
		}
	}

	// EvolutionRun CAS validation & conflict
	if r := doCore(http.MethodPut, "/v1/internal/store/evolution-runs/cas", `{"expected_version":0,"run":{"state":"open"}}`); r.Code != http.StatusBadRequest {
		t.Errorf("CAS missing run_id expected 400, got %d", r.Code)
	}
	if r := doCore(http.MethodPut, "/v1/internal/store/evolution-runs/cas", `{"expected_version":-1,"run":{"run_id":"r1","state":"open"}}`); r.Code != http.StatusBadRequest {
		t.Errorf("CAS negative version expected 400, got %d", r.Code)
	}
	run1 := v1.EvolutionRun{RunID: "run-cas-1", ToolName: "tool:cas", AliasURI: "tool:cas@s", ParentHash: "sha256:p1", State: "open"}
	updatedRun, err := rs.PutEvolutionRunCAS(0, run1)
	if err != nil {
		t.Fatalf("RemoteStore PutEvolutionRunCAS insert failed: %v", err)
	}
	if _, err := rs.PutEvolutionRunCAS(0, run1); !errors.Is(err, store.ErrEvolutionRunConflict) {
		t.Fatalf("expected ErrEvolutionRunConflict, got %v", err)
	}
	updatedRun.State = "mutating"
	if _, err := rs.PutEvolutionRunCAS(updatedRun.Version, updatedRun); err != nil {
		t.Fatalf("RemoteStore PutEvolutionRunCAS update failed: %v", err)
	}
	if _, ok := rs.GetEvolutionRun("run-cas-1"); !ok {
		t.Fatal("expected GetEvolutionRun hit")
	}

	// Outbox owned claim / release / fail / dispatched / invalid now / bad ttl
	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", "sha256:obcov1", nil)
	_ = core.Store.PutArtifact(store.ArtifactRecord{
		Artifact: v1.ToolArtifact{Name: "tool:obcov", ContentHash: "sha256:obcov1", ActorRole: v1.ActorHuman},
		State:    model.ArtifactDraft,
	}, &evt)
	if r := doCore(http.MethodGet, "/v1/internal/store/outbox/pending?now=not-a-time", ""); r.Code != http.StatusBadRequest {
		t.Errorf("invalid pending now expected 400, got %d", r.Code)
	}
	if r := doCore(http.MethodPost, "/v1/internal/store/outbox/"+evt.ID+"/claim", `{"ttl_ms":-5}`); r.Code != http.StatusBadRequest {
		t.Errorf("negative ttl_ms expected 400, got %d", r.Code)
	}
	if !rs.TryClaimOutboxOwned(evt.ID, "owner-a", 500*time.Millisecond) {
		t.Fatal("expected owned outbox claim success")
	}
	if _, err := rs.RecordOutboxFailureOwned(evt.ID, "wrong-owner", "err", time.Now().UTC(), 3); !errors.Is(err, store.ErrOutboxLeaseLost) {
		t.Fatalf("expected ErrOutboxLeaseLost, got %v", err)
	}
	if r := doCore(http.MethodPost, "/v1/internal/store/outbox/"+evt.ID+"/release", `{"owner_token":"a"}{"extra":1}`); r.Code != http.StatusBadRequest {
		t.Errorf("trailing JSON release expected 400, got %d", r.Code)
	}
	rs.ReleaseOutboxClaimOwned(evt.ID, "owner-a")
	if r := doCore(http.MethodPost, "/v1/internal/store/outbox/"+evt.ID+"/release", ""); r.Code != http.StatusOK {
		t.Errorf("empty body release expected 200, got %d", r.Code)
	}
	if err := rs.MarkOutboxDispatched(evt.ID); err != nil {
		t.Fatalf("MarkOutboxDispatched failed: %v", err)
	}

	// Approval CAS validation & conflict
	apr := v1.ApprovalRequest{ID: "apr-cas-1", ToolName: "tool:cas", Action: "promote_write_tool", Status: "pending"}
	if err := rs.PutApproval(apr); err != nil {
		t.Fatal(err)
	}
	if r := doCore(http.MethodPut, "/v1/internal/store/approvals/apr-cas-1/cas", `{"expected_status":"pending","approval":{"id":"other","status":"approved"}}`); r.Code != http.StatusBadRequest {
		t.Errorf("approval CAS id mismatch expected 400, got %d", r.Code)
	}
	if r := doCore(http.MethodPut, "/v1/internal/store/approvals/apr-cas-1/cas", `{"expected_status":"pending","approval":{"id":"apr-cas-1","status":""}}`); r.Code != http.StatusBadRequest {
		t.Errorf("approval CAS missing status expected 400, got %d", r.Code)
	}
	apr.Status = "approved"
	if err := rs.UpdateApprovalCAS("pending", apr); err != nil {
		t.Fatalf("UpdateApprovalCAS failed: %v", err)
	}
	if err := rs.UpdateApprovalCAS("pending", apr); !errors.Is(err, store.ErrApprovalConflict) {
		t.Fatalf("expected ErrApprovalConflict, got %v", err)
	}

	// Internal events publish & subscribe validation matrix
	if r := doCore(http.MethodPost, "/v1/internal/events/publish", `{"id":"","type":""}`); r.Code != http.StatusBadRequest {
		t.Errorf("publish missing id/type expected 400, got %d", r.Code)
	}
	subCases := []struct {
		body string
		code int
	}{
		{`{"url":"ftp://bad"}`, http.StatusBadRequest},
		{`{"url":"http://user:pass@gw.internal/ingest"}`, http.StatusBadRequest},
		{`{"url":"http://gw.internal/ingest","event_types":["a\nb"]}`, http.StatusBadRequest},
		{`{"url":"http://evil.example.com/ingest","event_types":["e1"]}`, http.StatusForbidden},
		{`{"url":"http://gw.internal/ingest","event_types":["e1"],"ttl_seconds":10}`, http.StatusOK},
		{`{"url":"http://gw.svc.local/ingest","event_types":["e1"],"ttl_seconds":999999}`, http.StatusOK},
	}
	for _, tc := range subCases {
		if r := doCore(http.MethodPost, "/v1/internal/events/subscribe", tc.body); r.Code != tc.code {
			t.Errorf("subscribe %s expected %d, got %d (%s)", tc.body, tc.code, r.Code, r.Body.String())
		}
	}

	// Core /metrics with quarantined route, pending approval, pending outbox, evolution runs
	_ = core.Store.PutRoute(v1.AliasRoute{AliasURI: "tool:q@s", ToolName: "tool:q", Mode: "quarantined_open"})
	_ = core.Store.PutApproval(v1.ApprovalRequest{ID: "apr-m", ToolName: "tool:q", Status: "pending"})
	if r := doCore(http.MethodGet, "/metrics", ""); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "evoregistry_routes_quarantined") {
		t.Errorf("GET /metrics failed: %d", r.Code)
	}

	// RuntimeService validation + ledger verification
	if _, err := NewRuntimeService(RuntimeServiceConfig{Mode: "production", ExecutorMode: "mock"}); err == nil {
		t.Error("expected fail-closed error for RuntimeService without store in production")
	}
	if _, err := NewRuntimeService(RuntimeServiceConfig{Mode: "dev", ExecutorMode: "invalid_mode"}); err == nil {
		t.Error("expected error for invalid executor mode")
	}
	if _, err := NewRuntimeService(RuntimeServiceConfig{Mode: "dev", ExecutorMode: "microvm", MicroVM: runtime.MicroVMConfig{Backend: "bogus"}}); err == nil {
		t.Error("expected error for invalid microvm backend")
	}
	rtSvc, err := NewRuntimeService(RuntimeServiceConfig{
		Mode:          "production",
		ExecutorMode:  "mock",
		InternalToken: tok,
		CoreURL:       "http://core.full",
		HTTPClient:    client,
	})
	if err != nil {
		t.Fatalf("NewRuntimeService failed: %v", err)
	}
	defer func() { _ = rtSvc.Close(context.Background()) }()
	rtH := rtSvc.Handler()
	doRT := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rtH.ServeHTTP(rec, req)
		return rec
	}
	if r := doRT(http.MethodGet, "/v1/health", ""); r.Code != http.StatusOK {
		t.Errorf("runtime health expected 200, got %d", r.Code)
	}
	if r := doRT(http.MethodPost, "/v1/execute", `{"artifact":{"name":"x"}}`); r.Code != http.StatusForbidden {
		t.Errorf("execute missing hash expected 403, got %d", r.Code)
	}
	if r := doRT(http.MethodPost, "/v1/execute", `{"artifact":{"content_hash":"sha256:missing"}}`); r.Code != http.StatusForbidden {
		t.Errorf("execute unknown hash expected 403, got %d", r.Code)
	}
	if r := doRT(http.MethodPost, "/v1/execute", `{"artifact":{"content_hash":"sha256:obcov1"}}`); r.Code != http.StatusForbidden {
		t.Errorf("execute non-active hash expected 403, got %d", r.Code)
	}
	seeded := core.Store.ListArtifacts()
	if len(seeded) > 0 {
		h0 := seeded[0].Artifact.ContentHash
		if r := doRT(http.MethodPost, "/v1/execute", `{"artifact":{"content_hash":"`+h0+`"},"input":{"ticker":"NVDA","year":2025}}`); r.Code != http.StatusOK {
			t.Errorf("execute active hash expected 200, got %d (%s)", r.Code, r.Body.String())
		}
	}

	// Gateway / Sandbox / Telemetry / Worker with injected MemoryBus
	memBus := events.NewMemoryBus(32)
	baseComp := ComponentServiceConfig{
		TargetCore:    "http://core.full",
		InternalToken: tok,
		HTTPClient:    client,
		Bus:           memBus,
	}
	gwSvc, err := NewGatewayService(baseComp)
	if err != nil {
		t.Fatalf("NewGatewayService failed: %v", err)
	}
	_ = gwSvc.Handler()
	_ = gwSvc.Close(context.Background())

	if _, err := NewSandboxService(SandboxServiceConfig{ComponentServiceConfig: baseComp, DriverName: "bogus"}); err == nil {
		t.Error("expected error for invalid sandbox driver")
	}
	if _, err := NewSandboxService(SandboxServiceConfig{ComponentServiceConfig: baseComp, DriverName: "microvm", MicroVM: runtime.MicroVMConfig{Backend: "bogus"}}); err == nil {
		t.Error("expected error for invalid sandbox microvm backend")
	}
	sbSvc, err := NewSandboxService(SandboxServiceConfig{ComponentServiceConfig: baseComp, DriverName: "mock"})
	if err != nil {
		t.Fatalf("NewSandboxService failed: %v", err)
	}
	_ = sbSvc.Handler()
	_ = sbSvc.Close(context.Background())

	telSvc, err := NewTelemetryService(TelemetryServiceConfig{ComponentServiceConfig: baseComp})
	if err != nil {
		t.Fatalf("NewTelemetryService failed: %v", err)
	}
	tRec := httptest.NewRecorder()
	tReq := httptest.NewRequest(http.MethodPost, "/v1/telemetry/record", strings.NewReader(`{"alias_uri":"tool:x@s","tool_name":"tool:x","content_hash":"h","result":{"success":true}}`))
	tReq.Header.Set("Authorization", "Bearer "+tok)
	telSvc.Handler().ServeHTTP(tRec, tReq)
	if tRec.Code != http.StatusAccepted {
		t.Errorf("telemetry record expected 202, got %d", tRec.Code)
	}
	_ = telSvc.Close(context.Background())

	if _, err := NewWorkerService(WorkerServiceConfig{ComponentServiceConfig: baseComp, LLMProvider: "bogus_llm"}); err == nil {
		t.Error("expected error for invalid worker LLM provider")
	}
	wSvc, err := NewWorkerService(WorkerServiceConfig{ComponentServiceConfig: baseComp, MaxAttempts: 2})
	if err != nil {
		t.Fatalf("NewWorkerService failed: %v", err)
	}
	_ = wSvc.Handler()
	_ = wSvc.Close(context.Background())
}
