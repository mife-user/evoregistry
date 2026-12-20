package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/config"
	"github.com/evoregistry/evoregistry/internal/egress"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/mcp"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
	"github.com/evoregistry/evoregistry/web/console"
)

// TestEndToEndSelfHealingLoop 验证完整黄金闭环：
// 注册 v1 -> MCP 调用成功 -> 上游字段变更崩溃 -> Telemetry 脱敏落盘并降级 ->
// Darwin 生成 v2 -> Gateway 双锁审计通过 -> Sandbox 真实崩溃回放通过 ->
// Alias 进入 probation 快速止血并在观察达标后原子晋升 @stable -> MCP 再次调用恢复成功。
func TestEndToEndSelfHealingLoop(t *testing.T) {
	application, err := NewAllInOne(config.DefaultDevConfig())
	if err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	ctx := context.Background()
	aliasURI := "tool:search_financial_report@stable"

	callMCP := func(id string) mcp.RPCResponse {
		params, _ := json.Marshal(map[string]any{
			"name": aliasURI,
			"arguments": map[string]any{
				"ticker":  "NVDA",
				"year":    2025,
				"api_key": "sk-secret-token-12345678",
			},
		})
		return application.MCP.HandleRequest(ctx, mcp.RPCRequest{
			JSONRPC: "2.0",
			ID:      id,
			Method:  "tools/call",
			Params:  params,
		})
	}

	// 1. 基线调用成功
	initialRoute := application.Router.ListRoutes()[0]
	v1Hash := initialRoute.PrimaryHash
	resp1 := callMCP("baseline-1")
	if resp1.Error != nil {
		t.Fatalf("baseline call failed: %+v", resp1.Error)
	}

	// 2. 注入上游 API 破坏性变更（annual_revenue -> total_revenue_usd）
	application.Runner.SetUpstreamSchemaV2Mode(true)
	// 连续调用 3 次触发 SLA 跌破 (< 85%)，激活 Telemetry -> Darwin -> Gateway -> Sandbox -> Probation
	for i := 0; i < 3; i++ {
		_ = callMCP("crash")
	}

	// 验证脱敏快照已生成且不含原始密钥
	snaps := application.Store.ListSnapshots()
	if len(snaps) == 0 {
		t.Fatal("expected forensic snapshots to be captured")
	}
	if snaps[0].InputPayload["api_key"] != "<REDACTED_SECRET>" {
		t.Fatalf("expected api_key to be redacted, got %v", snaps[0].InputPayload["api_key"])
	}
	if snaps[0].HTTPExchange == nil || snaps[0].HTTPExchange.RequestHeaders["Authorization"] != "<REDACTED_SECRET>" {
		t.Fatalf("expected http_exchange Authorization header to be redacted, got %+v", snaps[0].HTTPExchange)
	}

	// 验证候选 v2 已自动通过双锁审计与沙盒回放并切入 probation 观察晋升态
	midRoute := application.Router.ListRoutes()[0]
	if midRoute.Mode != string(model.RouteModeProbation) {
		t.Fatalf("expected probation mode after broken primary self-healing, got %+v", midRoute)
	}
	v2Hash := midRoute.CandidateHash
	if v2Hash == "" || v2Hash == v1Hash {
		t.Fatalf("expected new candidate hash v2, got %q", v2Hash)
	}

	// 3. 在 probation 观察期再通过 MCP 调用 3 次，验证业务已立即止血成功并自动原子晋升为 @stable
	for i := 0; i < 3; i++ {
		r := callMCP("probation-check")
		if r.Error != nil {
			t.Fatalf("probation call failed: %+v", r.Error)
		}
		resMap := r.Result.(map[string]any)
		if isErr, _ := resMap["isError"].(bool); isErr {
			t.Fatalf("expected probation call to succeed on healed v2, got error: %+v", resMap)
		}
	}

	finalRoute := application.Router.ListRoutes()[0]
	if finalRoute.PrimaryHash != v2Hash || finalRoute.FallbackHash != v1Hash || finalRoute.Mode != string(model.RouteModeDirect) {
		t.Fatalf("expected v2 promoted to @stable direct with v1 fallback, got %+v", finalRoute)
	}

	runs := application.Store.ListEvolutionRuns()
	if len(runs) == 0 || runs[0].State != string(model.RunPromoted) {
		t.Fatalf("expected evolution run to be promoted, got %+v", runs)
	}
}

// TestQuarantineAfterThreeFailedAttempts 验证熔断红线 1：
// Darwin 连续 3 次生成违规代码（包含 eval()）均被安全网关驳回后，刚性熔断为 quarantined 并触发告警事件，不再发生第 4 次重试。
func TestQuarantineAfterThreeFailedAttempts(t *testing.T) {
	application, err := NewAllInOne(config.DefaultDevConfig())
	if err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	ctx := context.Background()

	// 开启“强制生成违规代码”模式并注入故障
	application.Provider.SetForceUnsafe(true)
	application.Runner.SetUpstreamSchemaV2Mode(true)

	for i := 0; i < 3; i++ {
		params, _ := json.Marshal(map[string]any{
			"name":      "tool:search_financial_report@stable",
			"arguments": map[string]any{"ticker": "NVDA", "year": 2025},
		})
		_ = application.MCP.HandleRequest(ctx, mcp.RPCRequest{
			JSONRPC: "2.0",
			ID:      i + 1,
			Method:  "tools/call",
			Params:  params,
		})
	}

	runs := application.Store.ListEvolutionRuns()
	if len(runs) != 1 {
		t.Fatalf("expected exactly 1 evolution run (mutex enforced), got %d", len(runs))
	}
	if runs[0].State != string(model.RunQuarantined) {
		t.Fatalf("expected run state quarantined after 3 failed attempts, got %s", runs[0].State)
	}
	if runs[0].AttemptCount != model.MaxEvolutionAttempts {
		t.Fatalf("expected exactly %d attempts, got %d", model.MaxEvolutionAttempts, runs[0].AttemptCount)
	}

	// 验证路由已熔断打开且产生了 quarantined 告警事件与 BYO Policy 审计记录
	rt := application.Router.ListRoutes()[0]
	if rt.Mode != string(model.RouteModeQuarantinedOpen) {
		t.Fatalf("expected route mode quarantined_open, got %s", rt.Mode)
	}
	foundQuarantineEvt := false
	for _, e := range application.Bus.RecentEvents(50) {
		if e.Type == cloudevents.EventEvolutionQuarantined {
			foundQuarantineEvt = true
			break
		}
	}
	if !foundQuarantineEvt {
		t.Fatal("expected io.evoregistry.evolution.quarantined.v1 event to be published")
	}
	if len(application.Policy.Logs()) == 0 {
		t.Fatal("expected BYO policy engine to capture quarantine alert dispatch")
	}
}

func TestHTTPConsoleAndMCPEndpoints(t *testing.T) {
	application, err := NewAllInOne(config.DefaultDevConfig())
	if err != nil {
		t.Fatal(err)
	}
	handler := application.Handler()

	// 1. 验证内嵌可视化控制台 (GET /)
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/", nil)
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), "EvoRegistry Manager") {
		t.Fatalf("console GET / failed: status=%d", rec1.Code)
	}

	// 2. 验证健康检查 (GET /v1/health)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"status":"ok"`) {
		t.Fatalf("health GET /v1/health failed: status=%d body=%s", rec2.Code, rec2.Body.String())
	}

	// 3. 验证 MCP tools/list (POST /mcp)
	body := bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/mcp", body)
	req3.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("MCP POST /mcp failed: status=%d", rec3.Code)
	}
	var rpc mcp.RPCResponse
	if err := json.NewDecoder(rec3.Body).Decode(&rpc); err != nil {
		t.Fatalf("decode mcp response: %v", err)
	}
	raw, _ := json.Marshal(rpc.Result)
	if !strings.Contains(string(raw), "tool:search_financial_report@stable") {
		t.Fatalf("expected default alias in tools/list, got %s", string(raw))
	}
}

// TestSubprocessModeMCPAndSandboxExecution 验证在真实 subprocess 执行模式下，
// 提交真实 Python 工具通过 Gateway -> Sandbox(真实 python -I 回放) -> active -> MCP tools/call 全链路闭环。
func TestSubprocessModeMCPAndSandboxExecution(t *testing.T) {
	if _, err := runtime.FindPythonBinary(); err != nil {
		t.Skipf("python not available: %v", err)
	}
	cfg := config.DefaultDevConfig()
	cfg.ExecutorMode = "subprocess"
	application, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("bootstrap subprocess mode failed: %v", err)
	}
	ctx := context.Background()
	defer application.Close(ctx)
	if application.EgressProxy == nil || application.EgressProxy.Addr() == "" {
		t.Fatalf("expected transparent egress proxy started in subprocess mode")
	}

	art := v1.ToolArtifact{
		Name:            "tool:py_revenue_calc",
		Description:     "真实 Python 子进程执行与沙盒回放测试工具",
		CreatedBy:       "human:test",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage:     "python:3.11-slim",
			LockfileType:  "Pipfile.lock",
			LockfileHash:  "sha256:test",
			TimeoutMS:     15000,
			MemoryLimitMB: 128,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.sec\.gov/.*`},
			ForbiddenSyscalls: []string{"os.system", "eval"},
		},
		Contract: v1.ContractSpec{
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"ticker", "year"},
			},
			OutputSchema: map[string]any{
				"type":     "object",
				"required": []string{"revenue_usd", "source_url"},
			},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `def execute(params):
    ticker = params.get("ticker", "NVDA")
    year = int(params.get("year", 2025))
    return {
        "revenue_usd": year * 1000,
        "source_url": "https://api.sec.gov/v1/company/" + ticker + "/financials",
    }
`,
		},
	}

	rec, err := application.Ledger.SubmitArtifact(ctx, art, "")
	if err != nil {
		t.Fatalf("submit artifact failed: %v", err)
	}
	if rec.State != model.ArtifactActive {
		atts := application.Ledger.ListAttestations(rec.Artifact.ContentHash)
		t.Fatalf("expected artifact active after gateway+sandbox replay, got %s (attestations=%+v)", rec.State, atts)
	}

	aliasURI := "tool:py_revenue_calc@stable"
	if _, err := application.Router.BindDirect(aliasURI, art.Name, rec.Artifact.ContentHash, art.SideEffectLevel); err != nil {
		t.Fatalf("bind direct failed: %v", err)
	}

	params, _ := json.Marshal(map[string]any{
		"name":      aliasURI,
		"arguments": map[string]any{"ticker": "AAPL", "year": 2026},
	})
	resp := application.MCP.HandleRequest(ctx, mcp.RPCRequest{
		JSONRPC: "2.0",
		ID:      "sub-1",
		Method:  "tools/call",
		Params:  params,
	})
	if resp.Error != nil {
		t.Fatalf("mcp tools/call error: %+v", resp.Error)
	}
	resMap := resp.Result.(map[string]any)
	if isErr, _ := resMap["isError"].(bool); isErr {
		t.Fatalf("expected mcp tool call success, got %+v", resMap)
	}
	content := resMap["content"].([]map[string]any)
	text := content[0]["text"].(string)
	if !strings.Contains(text, "2026000") || !strings.Contains(text, "AAPL") {
		t.Fatalf("unexpected mcp output text: %s", text)
	}
}

func TestNewAllInOneRejectsUnsupportedExecutorMode(t *testing.T) {
	cfg := config.DefaultDevConfig()
	cfg.ExecutorMode = "subproces" // 拼写错误必须 fail-closed 拒绝
	if _, err := NewAllInOne(cfg); err == nil || !strings.Contains(err.Error(), "unsupported executor_mode") {
		t.Fatalf("expected unsupported executor_mode error, got %v", err)
	}

	cfg2 := config.DefaultDevConfig()
	cfg2.LLMProvider = "invalid_llm"
	if _, err := NewAllInOne(cfg2); err == nil || !strings.Contains(err.Error(), "unsupported llm provider") {
		t.Fatalf("expected unsupported llm provider error, got %v", err)
	}
}

func TestConsoleEmbeddedScriptAndAllRESTEndpoints(t *testing.T) {
	// 1. 提取内嵌控制台首个 <script>...</script> 校验 JS 语法零错误
	html := string(console.IndexHTML)
	openTag := "<script>"
	start := strings.Index(html, openTag)
	endRel := -1
	if start >= 0 {
		endRel = strings.Index(html[start+len(openTag):], "</script>")
	}
	if start < 0 || endRel < 0 {
		t.Fatal("missing <script> block in embedded console HTML")
	}
	scriptBody := html[start+len(openTag) : start+len(openTag)+endRel]
	if nodeBin, err := runtime.FindNodeBinary(); err == nil {
		jsPath := filepath.Join(t.TempDir(), "console_check.js")
		if err := os.WriteFile(jsPath, []byte(scriptBody), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(nodeBin, "--check", jsPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("console embedded JS syntax check failed: %v\n%s", err, string(out))
		}
	} else {
		t.Logf("skipping node --check (node not found): %v", err)
	}

	// 2. 覆盖控制台依赖的全部控制面 REST API、结构化字段及错误边界
	application, err := NewAllInOne(config.DefaultDevConfig())
	if err != nil {
		t.Fatal(err)
	}
	h := application.Handler()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		var rBody *bytes.Buffer
		if body != "" {
			rBody = bytes.NewBufferString(body)
		} else {
			rBody = &bytes.Buffer{}
		}
		req := httptest.NewRequest(method, path, rBody)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 404 & 400 边界校验
	if r404 := doReq(http.MethodGet, "/v1/tools/sha256:notfound", ""); r404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown tool hash, got %d", r404.Code)
	}
	if r400 := doReq(http.MethodPost, "/v1/tools", "{bad-json"); r400.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid json, got %d", r400.Code)
	}

	// GET /v1/tools & /v1/routes 记录基线 v1 哈希
	rTools := doReq(http.MethodGet, "/v1/tools", "")
	if rTools.Code != http.StatusOK {
		t.Fatalf("GET /v1/tools failed: %d", rTools.Code)
	}
	var routesResp struct {
		Routes []v1.AliasRoute `json:"routes"`
	}
	rRoutes := doReq(http.MethodGet, "/v1/routes", "")
	if rRoutes.Code != http.StatusOK || json.Unmarshal(rRoutes.Body.Bytes(), &routesResp) != nil || len(routesResp.Routes) == 0 {
		t.Fatalf("GET /v1/routes unexpected: %d %s", rRoutes.Code, rRoutes.Body.String())
	}
	seedV1Hash := routesResp.Routes[0].PrimaryHash

	// POST /v1/tools 提交新版本并通过 GET /v1/tools/{hash} 校验完整证明链（gateway + sandbox = 2 条）
	newArt := v1.ToolArtifact{
		Name:            "tool:search_financial_report",
		CreatedBy:       "human:rest-test",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "python:3.11-slim",
			TimeoutMS: 5000,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.sec\.gov/v1/.*`},
			ForbiddenSyscalls: []string{"os.system", "subprocess.Popen", "eval", "exec"},
		},
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object", "required": []string{"ticker"}},
			OutputSchema: map[string]any{"type": "object", "required": []string{"revenue_usd", "source_url"}},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `def execute(params):
    return {"revenue_usd": 999, "source_url": "https://api.sec.gov/v1/company/NVDA/financials"}
`,
		},
	}
	artJSON, _ := json.Marshal(newArt)
	rPostArt := doReq(http.MethodPost, "/v1/tools", string(artJSON))
	if rPostArt.Code != http.StatusCreated {
		t.Fatalf("POST /v1/tools failed: %d %s", rPostArt.Code, rPostArt.Body.String())
	}
	var created struct {
		Artifact v1.ToolArtifact `json:"artifact"`
		State    string          `json:"state"`
	}
	_ = json.Unmarshal(rPostArt.Body.Bytes(), &created)
	if created.Artifact.ContentHash == "" || created.State != string(model.ArtifactActive) {
		t.Fatalf("unexpected created tool record: %+v", created)
	}

	rGetArt := doReq(http.MethodGet, "/v1/tools/"+created.Artifact.ContentHash, "")
	var artDetail struct {
		Attestations []v1.Attestation `json:"attestations"`
	}
	if rGetArt.Code != http.StatusOK || json.Unmarshal(rGetArt.Body.Bytes(), &artDetail) != nil || len(artDetail.Attestations) != 2 {
		t.Fatalf("GET /v1/tools/{hash} expected 2 attestations, got code=%d body=%s", rGetArt.Code, rGetArt.Body.String())
	}

	// POST /v1/routes/promote -> 验证晋升为新版本，再 POST /v1/routes/rollback -> 精确回退至 seedV1Hash 且 mode=direct
	rPromote := doReq(http.MethodPost, "/v1/routes/promote", `{"alias_uri":"tool:search_financial_report@stable"}`)
	var promotedRoute v1.AliasRoute
	if rPromote.Code != http.StatusOK || json.Unmarshal(rPromote.Body.Bytes(), &promotedRoute) != nil || promotedRoute.PrimaryHash != created.Artifact.ContentHash {
		t.Fatalf("POST /v1/routes/promote failed: %d %s", rPromote.Code, rPromote.Body.String())
	}
	rRollback := doReq(http.MethodPost, "/v1/routes/rollback", `{"alias_uri":"tool:search_financial_report@stable","reason":"rest smoke"}`)
	var rolledRoute v1.AliasRoute
	if rRollback.Code != http.StatusOK || json.Unmarshal(rRollback.Body.Bytes(), &rolledRoute) != nil || rolledRoute.PrimaryHash != seedV1Hash || rolledRoute.Mode != string(model.RouteModeDirect) {
		t.Fatalf("POST /v1/routes/rollback failed: %d %s (want primary=%s)", rRollback.Code, rRollback.Body.String(), seedV1Hash)
	}

	// POST /v1/demo/trigger-evolution (heal) + GET /v1/incidents + GET /v1/events
	rDemo := doReq(http.MethodPost, "/v1/demo/trigger-evolution", `{"mode":"heal"}`)
	var demoHeal struct {
		Mode          string            `json:"mode"`
		EvolutionRuns []v1.EvolutionRun `json:"evolution_runs"`
	}
	if rDemo.Code != http.StatusOK || json.Unmarshal(rDemo.Body.Bytes(), &demoHeal) != nil || len(demoHeal.EvolutionRuns) == 0 {
		t.Fatalf("POST /v1/demo/trigger-evolution heal failed: %d %s", rDemo.Code, rDemo.Body.String())
	}
	rInc := doReq(http.MethodGet, "/v1/incidents", "")
	var incResp struct {
		Snapshots     []v1.ForensicSnapshot `json:"snapshots"`
		EvolutionRuns []v1.EvolutionRun     `json:"evolution_runs"`
	}
	if rInc.Code != http.StatusOK || json.Unmarshal(rInc.Body.Bytes(), &incResp) != nil || len(incResp.Snapshots) == 0 || incResp.Snapshots[0].InputPayload["api_key"] != "<REDACTED_SECRET>" {
		t.Fatalf("GET /v1/incidents failed or unredacted: %d %s", rInc.Code, rInc.Body.String())
	}
	rEvt := doReq(http.MethodGet, "/v1/events", "")
	var evtResp struct {
		Events []cloudevents.Event `json:"events"`
	}
	if rEvt.Code != http.StatusOK || json.Unmarshal(rEvt.Body.Bytes(), &evtResp) != nil || len(evtResp.Events) == 0 {
		t.Fatalf("GET /v1/events failed: %d %s", rEvt.Code, rEvt.Body.String())
	}

	// 在独立实例上验证 POST /v1/demo/trigger-evolution (quarantine) 分支
	appQ, err := NewAllInOne(config.DefaultDevConfig())
	if err != nil {
		t.Fatal(err)
	}
	recQ := httptest.NewRecorder()
	reqQ := httptest.NewRequest(http.MethodPost, "/v1/demo/trigger-evolution", bytes.NewBufferString(`{"mode":"quarantine"}`))
	reqQ.Header.Set("Content-Type", "application/json")
	appQ.Handler().ServeHTTP(recQ, reqQ)
	var demoQ struct {
		Routes        []v1.AliasRoute   `json:"routes"`
		EvolutionRuns []v1.EvolutionRun `json:"evolution_runs"`
	}
	if recQ.Code != http.StatusOK || json.Unmarshal(recQ.Body.Bytes(), &demoQ) != nil || len(demoQ.EvolutionRuns) != 1 || demoQ.EvolutionRuns[0].State != string(model.RunQuarantined) {
		t.Fatalf("POST /v1/demo/trigger-evolution quarantine failed: %d %s", recQ.Code, recQ.Body.String())
	}
}

// TestOutboxCrashRecoveryAndIdempotentHandlers 验证进程在写完 WAL 与 Outbox 后立刻“断电重启”，
// 新实例启动时 OutboxRelay 自动补偿派发遗留事件推进 Gateway -> Sandbox -> active，且重复投递幂等无异常。
func TestOutboxCrashRecoveryAndIdempotentHandlers(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "crash-recovery.wal.jsonl")

	// 1. 模拟崩溃前：Ledger 无总线连接，仅完成 ArtifactPendingAudit + pending Outbox 原子写盘
	stBefore, err := store.NewMemoryWALStore(walPath)
	if err != nil {
		t.Fatal(err)
	}
	ledBefore := ledger.NewService(stBefore, nil)
	art := v1.ToolArtifact{
		Name:            "tool:crash_recovery_demo",
		CreatedBy:       "human:crash-test",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "python:3.11-slim",
			TimeoutMS: 5000,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.sec\.gov/v1/.*`},
			ForbiddenSyscalls: []string{"os.system", "subprocess.Popen", "eval", "exec"},
		},
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object"},
			OutputSchema: map[string]any{"type": "object", "required": []string{"revenue_usd", "source_url"}},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `def execute(params):
    return {"revenue_usd": 42, "source_url": "https://api.sec.gov/v1/company/NVDA/financials"}
`,
		},
	}
	pendingRec, err := ledBefore.SubmitArtifact(context.Background(), art, "")
	if err != nil {
		t.Fatal(err)
	}
	if pendingRec.State != model.ArtifactPendingAudit {
		t.Fatalf("expected pre-crash state pending_audit, got %s", pendingRec.State)
	}
	draftEvt := stBefore.ListOutbox()[0].Event

	// 2. 模拟进程重启：从同一 WAL 启动完整 Application，OutboxRelay 自动补偿完成审计与沙盒回放
	cfg := config.DefaultDevConfig()
	cfg.WALPath = walPath
	restartedApp, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("restart NewAllInOne failed: %v", err)
	}
	defer restartedApp.Close(context.Background())

	recovered, ok := restartedApp.Ledger.GetArtifact(pendingRec.Artifact.ContentHash)
	if !ok || recovered.State != model.ArtifactActive {
		t.Fatalf("expected crashed pending_audit artifact to recover to active, got ok=%v state=%s", ok, recovered.State)
	}
	ob, ok := restartedApp.Store.GetOutbox(draftEvt.ID)
	if !ok || ob.Status != store.OutboxStatusDispatched {
		t.Fatalf("expected pre-crash outbox event dispatched, got ok=%v ob=%+v", ok, ob)
	}
	attsBefore := restartedApp.Ledger.ListAttestations(pendingRec.Artifact.ContentHash)
	if len(attsBefore) != 2 {
		t.Fatalf("expected exactly 2 attestations (gateway + sandbox), got %d", len(attsBefore))
	}

	// 3. 幂等性验证：重复投递 draft_created 与 audit_passed 不产生重复 attestation 或报错
	if err := restartedApp.Gateway.HandleDraftCreated(context.Background(), draftEvt); err != nil {
		t.Fatalf("idempotent HandleDraftCreated failed: %v", err)
	}
	if err := restartedApp.Sandbox.HandleAuditPassed(context.Background(), cloudevents.NewEvent(
		cloudevents.EventArtifactAuditPassed,
		"test",
		pendingRec.Artifact.ContentHash,
		map[string]any{"content_hash": pendingRec.Artifact.ContentHash},
	)); err != nil {
		t.Fatalf("idempotent HandleAuditPassed failed: %v", err)
	}
	if attsAfter := restartedApp.Ledger.ListAttestations(pendingRec.Artifact.ContentHash); len(attsAfter) != len(attsBefore) {
		t.Fatalf("expected no duplicate attestations on redelivery, got %d -> %d", len(attsBefore), len(attsAfter))
	}

	// 4. 验证 /v1/outbox 与 /v1/outbox/{id}/replay REST 端点
	h := restartedApp.Handler()
	reqList := httptest.NewRequest(http.MethodGet, "/v1/outbox", nil)
	recList := httptest.NewRecorder()
	h.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), `"records"`) {
		t.Fatalf("GET /v1/outbox failed: %d %s", recList.Code, recList.Body.String())
	}

	// 注入一条 dead_letter 记录后通过 REST API 重放
	dlEvt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "test", pendingRec.Artifact.ContentHash, map[string]any{
		"content_hash": pendingRec.Artifact.ContentHash,
	})
	dlArt := art
	dlArt.Name = "tool:rest_dl_replay"
	dlArt.Payload.SourceCode = "def execute(p): return {'revenue_usd': 1, 'source_url': 'https://api.sec.gov/v1/x'}"
	stMem, _ := restartedApp.Store.(*store.MemoryWALStore)
	if stMem != nil {
		// 直接使用 store 写入一条 pending outbox 并推进到 dead_letter
		_ = stMem.PutArtifact(store.ArtifactRecord{
			Artifact: v1.ToolArtifact{
				ContentHash:     "sha256:rest-dl-replay",
				Name:            dlArt.Name,
				ActorRole:       v1.ActorHuman,
				SideEffectLevel: v1.SideEffectReadOnly,
				CreatedAt:       time.Now().UTC(),
				SecurityManifest: v1.SecurityManifest{
					EgressAllowlist: []string{`^https://api\.sec\.gov/v1/.*`},
				},
				Contract: art.Contract,
				Payload:  dlArt.Payload,
			},
			State: model.ArtifactPendingAudit,
		}, &dlEvt)
		_, _ = stMem.RecordOutboxFailure(dlEvt.ID, "forced dl", time.Now().UTC(), 1)
	}

	reqReplay := httptest.NewRequest(http.MethodPost, "/v1/outbox/"+dlEvt.ID+"/replay", nil)
	recReplay := httptest.NewRecorder()
	h.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusOK {
		t.Fatalf("POST /v1/outbox/{id}/replay failed: %d %s", recReplay.Code, recReplay.Body.String())
	}
	var replayed store.OutboxRecord
	if err := json.Unmarshal(recReplay.Body.Bytes(), &replayed); err != nil || replayed.Status != store.OutboxStatusDispatched {
		t.Fatalf("expected replayed outbox record dispatched, got err=%v rec=%+v", err, replayed)
	}

	req404 := httptest.NewRequest(http.MethodPost, "/v1/outbox/evt-does-not-exist/replay", nil)
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown outbox replay, got %d", rec404.Code)
	}

	// 非 dead_letter 记录调用 replay 返回 400
	req400Replay := httptest.NewRequest(http.MethodPost, "/v1/outbox/"+dlEvt.ID+"/replay", nil)
	rec400Replay := httptest.NewRecorder()
	h.ServeHTTP(rec400Replay, req400Replay)
	if rec400Replay.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 replaying non-dead-letter outbox event, got %d", rec400Replay.Code)
	}

	// 公共 POST /v1/tools 拒绝伪造 actor_role=system
	sysBody, _ := json.Marshal(v1.ToolArtifact{
		Name:      "tool:forged_sys",
		ActorRole: v1.ActorSystem,
		Payload:   v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	})
	reqSys := httptest.NewRequest(http.MethodPost, "/v1/tools", bytes.NewBuffer(sysBody))
	reqSys.Header.Set("Content-Type", "application/json")
	recSys := httptest.NewRecorder()
	h.ServeHTTP(recSys, reqSys)
	if recSys.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for actor_role=system via HTTP API, got %d", recSys.Code)
	}

	// 校验关闭后 /v1/health 反映 outbox_relay=stopped
	_ = restartedApp.Close(context.Background())
	reqH := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	recH := httptest.NewRecorder()
	h.ServeHTTP(recH, reqH)
	if !strings.Contains(recH.Body.String(), `"outbox_relay":"stopped"`) {
		t.Fatalf("expected outbox_relay=stopped after Close, got %s", recH.Body.String())
	}

	// 校验 Policy.Engine 按 evt.ID 去重 & AdminToken 鉴权
	cfgAuth := config.DefaultDevConfig()
	cfgAuth.AdminToken = "top-secret-token"
	authApp, err := NewAllInOne(cfgAuth)
	if err != nil {
		t.Fatal(err)
	}
	defer authApp.Close(context.Background())

	qEvt := cloudevents.NewEvent(cloudevents.EventEvolutionQuarantined, "test", "tool:dup", nil)
	_ = authApp.Policy.HandleEvent(context.Background(), qEvt)
	_ = authApp.Policy.HandleEvent(context.Background(), qEvt)
	if len(authApp.Policy.Logs()) != 1 {
		t.Fatalf("expected policy engine to deduplicate by event ID, got %d logs", len(authApp.Policy.Logs()))
	}

	reqUnauth := httptest.NewRequest(http.MethodPost, "/v1/routes/promote", bytes.NewBufferString(`{"alias_uri":"x"}`))
	recUnauth := httptest.NewRecorder()
	authApp.Handler().ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without admin token, got %d", recUnauth.Code)
	}
}

func TestNewAllInOneContainerModeBootstrapAndSeedValidation(t *testing.T) {
	// 1. 非法 ContainerEngine 必须 fail-fast 拦截
	badCfg := config.DefaultDevConfig()
	badCfg.ExecutorMode = "container"
	badCfg.ContainerEngine = "dokcer"
	if _, err := NewAllInOne(badCfg); err == nil || !strings.Contains(err.Error(), "unsupported container_engine") {
		t.Fatalf("expected unsupported container_engine error, got %v", err)
	}

	// 2. 合法 container 模式正确组装 ContainerExecutor、TransparentProxy 与可运行种子工具源码
	cfg := config.DefaultDevConfig()
	cfg.ExecutorMode = "container"
	cfg.ContainerEngine = "docker"
	cfg.ContainerNetwork = "evoreg-isolated"
	ctrApp, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne container mode failed: %v", err)
	}
	defer ctrApp.Close(context.Background())

	if ctrApp.Container == nil || ctrApp.EgressProxy == nil || ctrApp.EgressProxy.Addr() == "" {
		t.Fatalf("expected Container executor and EgressProxy initialized in container mode")
	}
	arts := ctrApp.Ledger.ListArtifacts()
	if len(arts) == 0 || strings.Contains(arts[0].Artifact.Payload.SourceCode, "resp_json") {
		t.Fatalf("expected container-mode seed source without undefined mock resp_json, got %+v", arts)
	}
}

func TestSkillDAGRESTRegisterAndExecuteEndToEnd(t *testing.T) {
	application, err := NewAllInOne(config.DefaultDevConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer application.Close(context.Background())

	h := application.Handler()

	// 1. 注册一个双节点并发 Skill（两个分支并发调用默认财务工具并映射各自参数）
	skillPayload := v1.SkillSpec{
		Name:        "skill:compare_tickers",
		Description: "并发对比两只标的的年度财报",
		Nodes: []v1.SkillNode{
			{
				ID:      "primary_fetch",
				ToolRef: "tool:search_financial_report@stable",
				InputMapping: map[string]string{
					"ticker": "$.input.first_ticker",
					"year":   "$.input.year",
				},
			},
			{
				ID:      "peer_fetch",
				ToolRef: "tool:search_financial_report@stable",
				InputMapping: map[string]string{
					"ticker": "$.input.second_ticker",
					"year":   "$.input.year",
				},
			},
		},
		OutputMapping: map[string]string{
			"primary_revenue": "$.nodes.primary_fetch.output.revenue_usd",
			"peer_source":     "$.nodes.peer_fetch.output.source_url",
		},
	}
	body, _ := json.Marshal(skillPayload)
	reqPost := httptest.NewRequest(http.MethodPost, "/v1/skills", bytes.NewBuffer(body))
	reqPost.Header.Set("Content-Type", "application/json")
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusCreated {
		t.Fatalf("POST /v1/skills failed: %d %s", recPost.Code, recPost.Body.String())
	}
	var created v1.SkillSpec
	if err := json.Unmarshal(recPost.Body.Bytes(), &created); err != nil || !strings.HasPrefix(created.ContentHash, "sha256:") {
		t.Fatalf("expected deterministic sha256 content_hash, got err=%v sk=%+v", err, created)
	}

	// 2. GET /v1/skills 枚举验证
	reqList := httptest.NewRequest(http.MethodGet, "/v1/skills", nil)
	recList := httptest.NewRecorder()
	h.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), "skill:compare_tickers") {
		t.Fatalf("GET /v1/skills failed: %d %s", recList.Code, recList.Body.String())
	}

	// 3. POST /v1/skills/{name}/execute 真实执行并验证 OutputMapping 结果
	execBody := `{"first_ticker":"NVDA","second_ticker":"AAPL","year":2025}`
	reqExec := httptest.NewRequest(http.MethodPost, "/v1/skills/skill:compare_tickers/execute", bytes.NewBufferString(execBody))
	reqExec.Header.Set("Content-Type", "application/json")
	recExec := httptest.NewRecorder()
	h.ServeHTTP(recExec, reqExec)
	if recExec.Code != http.StatusOK {
		t.Fatalf("POST /v1/skills/{name}/execute failed: %d %s", recExec.Code, recExec.Body.String())
	}
	var execRes runtime.SkillExecutionResult
	if err := json.Unmarshal(recExec.Body.Bytes(), &execRes); err != nil || !execRes.Success {
		t.Fatalf("unexpected skill execution result: err=%v res=%+v", err, execRes)
	}
	if execRes.Output["peer_source"] != "https://api.sec.gov/v1/company/AAPL/financials" {
		t.Fatalf("unexpected mapped peer_source: %+v", execRes.Output)
	}

	// 4. 非法硬编码 sha256 Skill 引用与畸形名称/JSONPath 必须被拒绝
	for _, badSkill := range []string{
		`{"name":"skill:bad_ref","nodes":[{"id":"n1","tool_ref":"sha256:1234"}]}`,
		`{"name":"team/bad","nodes":[{"id":"n1","tool_ref":"tool:a@stable"}]}`,
		`{"name":"skill:bad_jp","nodes":[{"id":"n1","tool_ref":"tool:a@stable","input_mapping":{"x":"$['unclosed]"}}]}`,
	} {
		reqBad := httptest.NewRequest(http.MethodPost, "/v1/skills", bytes.NewBufferString(badSkill))
		reqBad.Header.Set("Content-Type", "application/json")
		recBad := httptest.NewRecorder()
		h.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid skill %s, got %d", badSkill, recBad.Code)
		}
	}

	// 5. 验证 fail_fast 级联取消兄弟节点不会污染健康工具的 ForensicSnapshot/SLA
	snapsBefore := len(application.Store.ListSnapshots())
	startedC := make(chan struct{})
	releasedC := make(chan struct{})
	cancelOrch := runtime.NewSkillOrchestrator(runtime.AliasCallFunc(func(callCtx context.Context, aliasURI string, args map[string]any) runtime.ExecutionResult {
		if aliasURI == "tool:fail_node@stable" {
			<-startedC
			return runtime.ExecutionResult{Success: false, ErrorType: "KeyError", ErrorMessage: "boom"}
		}
		close(startedC)
		<-callCtx.Done()
		close(releasedC)
		res := runtime.ExecutionResult{Success: false, ErrorType: "ContextCanceled", ErrorMessage: callCtx.Err().Error()}
		if !(callCtx.Err() != nil && res.ErrorType == "ContextCanceled") {
			application.Telemetry.RecordExecution(context.WithoutCancel(callCtx), aliasURI, "tool:search_financial_report", "sha256:x", false, args, res)
		}
		return res
	}), 4)
	resFF := cancelOrch.Execute(context.Background(), v1.SkillSpec{
		Name: "skill:ff_tel_guard",
		Nodes: []v1.SkillNode{
			{ID: "F", ToolRef: "tool:fail_node@stable", OnFailure: v1.SkillFailureFailFast},
			{ID: "H", ToolRef: "tool:search_financial_report@stable"},
		},
	}, nil)
	<-releasedC
	if resFF.Success || len(application.Store.ListSnapshots()) != snapsBefore {
		t.Fatalf("expected fail_fast cancellation not to pollute forensic snapshots (before=%d after=%d)", snapsBefore, len(application.Store.ListSnapshots()))
	}

	// 6. 空 Body 与 404 执行测试
	req404 := httptest.NewRequest(http.MethodPost, "/v1/skills/skill:missing/execute", nil)
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 executing missing skill, got %d", rec404.Code)
	}
}

type appPipeAddr string

func (a appPipeAddr) Network() string { return "pipe" }
func (a appPipeAddr) String() string  { return string(a) }

type appPipeListener struct {
	addr   appPipeAddr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *appPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *appPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *appPipeListener) Addr() net.Addr { return l.addr }

func TestEndToEndSelfHealingPushesMCPToolsListChangedSSE(t *testing.T) {
	application, err := NewAllInOne(config.DefaultDevConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer application.Close(context.Background())

	ln := &appPipeListener{
		addr:   appPipeAddr("127.0.0.1:18082"),
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
	srv := &http.Server{Handler: application.Handler()}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(ln)
	}()
	defer func() {
		_ = ln.Close()
		_ = srv.Close()
		<-srvDone
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				cSide, sSide := net.Pipe()
				select {
				case ln.conns <- sSide:
					return cSide, nil
				case <-ln.closed:
					_ = cSide.Close()
					_ = sSide.Close()
					return nil, net.ErrClosed
				}
			},
		},
	}
	defer client.CloseIdleConnections()

	// 连接 GET /mcp SSE 监听路由变更推送
	reqSSE, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:18082/mcp", nil)
	reqSSE.Header.Set("Accept", "text/event-stream")
	respSSE, err := client.Do(reqSSE)
	if err != nil {
		t.Fatal(err)
	}
	defer respSSE.Body.Close()

	connectedCh := make(chan struct{}, 1)
	notifCh := make(chan string, 8)
	go func() {
		sc := bufio.NewScanner(respSSE.Body)
		for sc.Scan() {
			line := sc.Text()
			if line == ": connected" {
				select {
				case connectedCh <- struct{}{}:
				default:
				}
			}
			if strings.HasPrefix(line, "data: ") && strings.Contains(line, "notifications/tools/list_changed") {
				notifCh <- line
			}
		}
	}()

	select {
	case <-connectedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSE : connected handshake")
	}

	// 触发一次自愈演练并完成晋升，SSE 客户端应实时收到 tools/list_changed
	respDemo, err := client.Post("http://127.0.0.1:18082/v1/demo/trigger-evolution", "application/json", bytes.NewBufferString(`{"mode":"heal"}`))
	if err != nil {
		t.Fatal(err)
	}
	respDemo.Body.Close()
	if respDemo.StatusCode != http.StatusOK {
		t.Fatalf("trigger-evolution failed: %d", respDemo.StatusCode)
	}

	select {
	case msg := <-notifCh:
		if !strings.Contains(msg, "notifications/tools/list_changed") {
			t.Fatalf("unexpected SSE notification: %s", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for notifications/tools/list_changed on GET /mcp SSE during self-healing")
	}

	// 触发一次路由回滚 -> 同样收到 tools/list_changed，且随后的 tools/list 反映最新状态
	respRB, err := client.Post("http://127.0.0.1:18082/v1/routes/rollback", "application/json", bytes.NewBufferString(`{"alias_uri":"tool:search_financial_report@stable","reason":"sse verify"}`))
	if err != nil {
		t.Fatal(err)
	}
	respRB.Body.Close()
	if respRB.StatusCode != http.StatusOK {
		t.Fatalf("rollback failed: %d", respRB.StatusCode)
	}
	select {
	case msg := <-notifCh:
		if !strings.Contains(msg, "notifications/tools/list_changed") {
			t.Fatalf("unexpected SSE notification after rollback: %s", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for notifications/tools/list_changed after rollback")
	}

	// 收到通知后调用 tools/list 验证可正常拉取最新工具列表
	respList, err := client.Post("http://127.0.0.1:18082/mcp", "application/json", bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer respList.Body.Close()
	if respList.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp tools/list failed: %d", respList.StatusCode)
	}
}

func TestNewAllInOneEmbeddedStorageRestartAndInvalidDriver(t *testing.T) {
	badCfg := config.DefaultDevConfig()
	badCfg.StorageDriver = "sqlite_external"
	if _, err := NewAllInOne(badCfg); err == nil || !strings.Contains(err.Error(), "unsupported storage_driver") {
		t.Fatalf("expected unsupported storage_driver error, got %v", err)
	}

	dataDir := filepath.Join(t.TempDir(), "app-embedded")
	cfg := config.DefaultDevConfig()
	cfg.StorageDriver = "embedded"
	cfg.DataDir = dataDir

	app1, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne embedded 1 failed: %v", err)
	}
	// 注册一个 Skill 并在触发关闭前压缩快照
	sk := v1.SkillSpec{
		Name:        "skill:embedded_restart",
		ContentHash: "sha256:sk-emb-1",
		Nodes:       []v1.SkillNode{{ID: "s1", ToolRef: "tool:search_financial_report@stable"}},
	}
	if err := app1.Store.PutSkill(sk); err != nil {
		t.Fatal(err)
	}
	if emb, ok := app1.Store.(*store.EmbeddedStore); ok {
		if err := emb.Compact(); err != nil {
			t.Fatal(err)
		}
	}
	_ = app1.Close(context.Background())

	// 从同一 DataDir 重启，校验 Tool、Route 与 Skill 完整恢复
	app2, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne embedded 2 failed: %v", err)
	}
	defer app2.Close(context.Background())
	if gotSk, ok := app2.Store.GetSkill("skill:embedded_restart"); !ok || gotSk.ContentHash != "sha256:sk-emb-1" {
		t.Fatalf("expected skill restored after embedded restart, got ok=%v sk=%+v", ok, gotSk)
	}
	if len(app2.Router.ListRoutes()) == 0 {
		t.Fatal("expected seeded route restored from embedded store")
	}
	if err := app2.Close(context.Background()); err != nil {
		t.Fatalf("app2.Close failed: %v", err)
	}

	// 验证 LoadConfigFile -> NewAllInOne 完整集成以及 Close 自动关闭实现 io.Closer 的 Store
	cfgDir := t.TempDir()
	yamlPath := filepath.Join(cfgDir, "evo.yaml")
	embDir := filepath.Join(cfgDir, "emb-data")
	yamlBody := "mode: standalone\nserver:\n  addr: 127.0.0.1:0\n  admin_token: yaml-secret\nstorage:\n  driver: embedded\n  data_dir: " +
		filepath.ToSlash(embDir) + "\n  auto_compact_ops: 8\n  disable_fsync: true\n"
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o644); err != nil {
		t.Fatal(err)
	}
	loadedCfg, err := config.LoadConfigFile(yamlPath)
	if err != nil {
		t.Fatalf("LoadConfigFile failed: %v", err)
	}
	yamlApp, err := NewAllInOne(loadedCfg)
	if err != nil {
		t.Fatalf("NewAllInOne from YAML failed: %v", err)
	}
	if err := yamlApp.Close(context.Background()); err != nil {
		t.Fatalf("yamlApp.Close failed: %v", err)
	}
}

func TestSchemaPrecheckOnSubmitAndSkillEngineInputValidation(t *testing.T) {
	application, err := NewAllInOne(config.DefaultDevConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer application.Close(context.Background())

	h := application.Handler()

	// 1. 控制面 POST /v1/tools 预检拒绝非法 Schema（如无效正则、悬空 $ref）
	badArt := v1.ToolArtifact{
		Name:            "tool:bad_schema",
		CreatedBy:       "human:test",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Contract: v1.ContractSpec{
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"ticker": map[string]any{"type": "string", "pattern": "[unclosed"},
				},
			},
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	body, _ := json.Marshal(badArt)
	req := httptest.NewRequest(http.MethodPost, "/v1/tools", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid input_schema") {
		t.Fatalf("expected 400 invalid input_schema, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. 数据面 SkillEngine 严格拦截不符合 InputSchema 的节点入参（返回 InputSchemaViolation 且不污染健康工具 SLA）
	res := application.SkillEngine.Execute(context.Background(), v1.SkillSpec{
		Name: "skill:invalid_input_guard",
		Nodes: []v1.SkillNode{
			{
				ID:      "n1",
				ToolRef: "tool:search_financial_report@stable",
				InputMapping: map[string]string{
					"ticker": "$.input.bad_num",
					"year":   "$.input.bad_year",
				},
			},
		},
	}, map[string]any{
		"bad_num":  12345,       // 种子工具期望 ticker 为 string
		"bad_year": "not-an-int", // 种子工具期望 year 为 integer
	})
	if res.Success {
		t.Fatalf("expected skill execution failure on InputSchemaViolation, got %+v", res)
	}
	nodeRes := res.NodeResults["n1"]
	if nodeRes.ErrorType != "InputSchemaViolation" {
		t.Fatalf("expected InputSchemaViolation error_type, got %+v", nodeRes)
	}
	if snaps := application.Store.ListSnapshots(); len(snaps) != 0 {
		t.Fatalf("expected no forensic snapshots created on InputSchemaViolation, got %+v", snaps)
	}
}

type testRoundTripper func(*http.Request) (*http.Response, error)

func (f testRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// TestMultiReplicaHARouteSyncWithWebhookBus 验证双副本共享 Store + WebhookBus 互连时的跨副本路由原子同步。
func TestMultiReplicaHARouteSyncWithWebhookBus(t *testing.T) {
	sharedStore, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.RWMutex
	handlers := make(map[string]http.Handler)
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
			mu.RLock()
			h := handlers[req.URL.Host]
			mu.RUnlock()
			if h == nil {
				return nil, http.ErrServerClosed
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}

	busA, err := events.NewWebhookBus(events.WebhookConfig{
		NodeID:        "ha-replica-a",
		SigningSecret: "ha-secret",
		HTTPClient:    client,
		Endpoints: []events.WebhookEndpoint{
			{URL: "http://replica-b.internal/v1/events/ingest"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	busB, err := events.NewWebhookBus(events.WebhookConfig{
		NodeID:        "ha-replica-b",
		SigningSecret: "ha-secret",
		HTTPClient:    client,
		Endpoints: []events.WebhookEndpoint{
			{URL: "http://replica-a.internal/v1/events/ingest"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	appA, err := NewAllInOneWithDeps(config.DefaultDevConfig(), sharedStore, busA)
	if err != nil {
		t.Fatal(err)
	}
	defer appA.Close(context.Background())

	appB, err := NewAllInOneWithDeps(config.DefaultDevConfig(), sharedStore, busB)
	if err != nil {
		t.Fatal(err)
	}
	defer appB.Close(context.Background())

	mu.Lock()
	handlers["replica-a.internal"] = appA.Handler()
	handlers["replica-b.internal"] = appB.Handler()
	mu.Unlock()

	// 在 Replica A 注册新工具并绑定新别名
	newArt := v1.ToolArtifact{
		Name:            "tool:ha_sync_tool",
		Description:     "HA sync verification tool",
		CreatedBy:       "human:alice",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "ghcr.io/evoregistry/python-runner:3.11-slim",
			TimeoutMS: 3000,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.sec\.gov/v1/.*`},
			ForbiddenSyscalls: []string{"os.system", "subprocess.Popen", "eval", "exec"},
		},
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object"},
			OutputSchema: map[string]any{"type": "object"},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: "def execute(p):\n    return {'ok': True}\n",
		},
	}
	rec, err := appA.Ledger.SubmitArtifact(context.Background(), newArt, "")
	if err != nil {
		t.Fatalf("appA SubmitArtifact failed: %v", err)
	}
	if _, err := appA.Router.BindDirect("tool:ha_sync_tool@stable", newArt.Name, rec.Artifact.ContentHash, v1.SideEffectReadOnly); err != nil {
		t.Fatalf("appA BindDirect failed: %v", err)
	}

	// Replica B 未直接写入路由，应通过 Webhook 事件自动同步快照
	dec, err := appB.Router.Resolve("tool:ha_sync_tool@stable")
	if err != nil || dec.TargetHash != rec.Artifact.ContentHash {
		t.Fatalf("expected appB router synced to %s, got dec=%+v err=%v", rec.Artifact.ContentHash, dec, err)
	}

	// 验证 configs/config.prod.yaml 解析完整正确
	prodCfg, err := config.LoadConfigFile(filepath.Join("..", "..", "configs", "config.prod.yaml"))
	if err != nil {
		t.Fatalf("LoadConfigFile config.prod.yaml failed: %v", err)
	}
	if prodCfg.StorageDriver != "postgres" || prodCfg.EventBusDriver != "nats_jetstream" || prodCfg.EventBusStream != "EVOREGISTRY_EVENTS" {
		t.Fatalf("unexpected config.prod.yaml parsed fields: %+v", prodCfg)
	}
}

func TestPersistentVCRAndHumanApprovalUnquarantineWorkflow(t *testing.T) {
	dataDir := t.TempDir()
	cfg := config.DefaultDevConfig()
	cfg.StorageDriver = "embedded"
	cfg.DataDir = dataDir

	app1, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne embedded: %v", err)
	}
	h1 := app1.Handler()

	// 1. 录制含敏感头的 VCR cassette 并验证脱敏落盘
	vcrBody := `{"key":"POST https://api.sec.gov/v1/orders","tool_name":"tool:place_order","method":"POST","url":"https://api.sec.gov/v1/orders","status_code":201,"request_headers":{"Authorization":"Bearer sk-real-999","X-Api-Key":"sec-123","Content-Type":"application/json"},"response_headers":{"Set-Cookie":["sid=secret-cookie"]},"response_body_b64":"eyJvayI6dHJ1ZX0="}`
	recReq := httptest.NewRequest(http.MethodPost, "/v1/vcr", strings.NewReader(vcrBody))
	recReq.Header.Set("Content-Type", "application/json")
	recW := httptest.NewRecorder()
	h1.ServeHTTP(recW, recReq)
	if recW.Code != http.StatusCreated {
		t.Fatalf("POST /v1/vcr failed: %d %s", recW.Code, recW.Body.String())
	}
	if strings.Contains(recW.Body.String(), "sk-real-999") || strings.Contains(recW.Body.String(), "sec-123") || strings.Contains(recW.Body.String(), "secret-cookie") {
		t.Fatalf("expected sensitive headers redacted in persisted VCR, got %s", recW.Body.String())
	}
	_ = app1.Close(context.Background())

	// 2. 重启 EmbeddedStore，验证 VCR 跨重启恢复且脱敏保留
	app2, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("restart NewAllInOne embedded: %v", err)
	}
	defer app2.Close(context.Background())
	h2 := app2.Handler()

	if ex, ok := app2.VCR.Lookup("POST https://api.sec.gov/v1/orders"); !ok || ex.ResponseStatus != 201 || ex.RequestHeaders["Authorization"] != "<REDACTED_SECRET>" {
		t.Fatalf("expected restored redacted VCR after restart, got ok=%v ex=%+v", ok, ex)
	}

	// 3. 沙盒回放 non_idempotent 写工具未命中 VCR 必须 403 Fail-Closed
	proxy := egress.NewTransparentProxy(app2.VCR)
	if err := proxy.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer proxy.Close(context.Background())
	writeArt := v1.ToolArtifact{
		Name:            "tool:place_order",
		CreatedBy:       "human:alice",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectNonIdempotent,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "ghcr.io/evoregistry/python-runner:3.11-slim",
			TimeoutMS: 3000,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.sec\.gov/v1/.*`},
			ForbiddenSyscalls: []string{"os.system", "subprocess.Popen", "eval", "exec"},
		},
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object"},
			OutputSchema: map[string]any{"type": "object"},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: "def execute(p):\n    return {'revenue_usd': 1, 'source_url': 'https://api.sec.gov/v1/orders'}\n",
		},
	}
	sessID, _, err := proxy.StartSession(writeArt, true)
	if err != nil {
		t.Fatal(err)
	}
	missReq := httptest.NewRequest(http.MethodPost, "https://api.sec.gov/v1/uncached", nil)
	missReq.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("evoreg:"+sessID)))
	missW := httptest.NewRecorder()
	proxy.ServeHTTP(missW, missReq)
	if missW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 fail-closed on unrecorded write in sandbox replay, got %d", missW.Code)
	}
	_ = proxy.EndSession(sessID)

	// 4. 提交 non_idempotent 写工具 v1 (active) + 绑定别名，再提交 v2 触发人工审批队列
	v1Rec, err := app2.Ledger.SeedActiveArtifact(writeArt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app2.Router.BindDirect("tool:place_order@stable", writeArt.Name, v1Rec.Artifact.ContentHash, v1.SideEffectNonIdempotent); err != nil {
		t.Fatal(err)
	}
	writeV2 := writeArt
	writeV2.ParentHash = v1Rec.Artifact.ContentHash
	writeV2.Payload.SourceCode = "def execute(p):\n    return {'revenue_usd': 2, 'source_url': 'https://api.sec.gov/v1/orders'}\n"
	v2Rec, err := app2.Ledger.SubmitArtifact(context.Background(), writeV2, "run-write-1")
	if err != nil {
		t.Fatal(err)
	}

	// 路由应仍指向 v1，且审批队列出现 pending 工单
	rtBefore, _ := app2.Store.GetRoute("tool:place_order@stable")
	if rtBefore.CandidateHash != "" {
		t.Fatalf("non_idempotent candidate must not auto-rollout before human approval, got %+v", rtBefore)
	}
	approvals := app2.Store.ListApprovals()
	if len(approvals) != 1 || approvals[0].Status != "pending" || approvals[0].TargetHash != v2Rec.Artifact.ContentHash {
		t.Fatalf("expected 1 pending approval for v2, got %+v", approvals)
	}

	// 人工批准后应切换候选灰度，且重复批准返回 409 Conflict
	apReq := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approvals[0].ID+"/approve", strings.NewReader(`{"reviewed_by":"human:bob","comment":"verified VCR"}`))
	apW := httptest.NewRecorder()
	h2.ServeHTTP(apW, apReq)
	if apW.Code != http.StatusOK {
		t.Fatalf("POST /v1/approvals/{id}/approve failed: %d %s", apW.Code, apW.Body.String())
	}
	rtAfter, _ := app2.Store.GetRoute("tool:place_order@stable")
	if rtAfter.CandidateHash != v2Rec.Artifact.ContentHash {
		t.Fatalf("expected candidate rollout %s after approval, got %+v", v2Rec.Artifact.ContentHash, rtAfter)
	}
	dupW := httptest.NewRecorder()
	h2.ServeHTTP(dupW, httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approvals[0].ID+"/approve", strings.NewReader(`{}`)))
	if dupW.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate approve, got %d", dupW.Code)
	}

	// 5. 熔断后人工解封恢复 direct
	if err := app2.Store.PutRoute(v1.AliasRoute{
		AliasURI:    "tool:place_order@stable",
		ToolName:    "tool:place_order",
		PrimaryHash: v1Rec.Artifact.ContentHash,
		Mode:        string(model.RouteModeQuarantinedOpen),
		SideEffect:  v1.SideEffectNonIdempotent,
	}); err != nil {
		t.Fatal(err)
	}
	app2.Router.SyncFromStore()
	unqReq := httptest.NewRequest(http.MethodPost, "/v1/routes/unquarantine", strings.NewReader(`{"alias_uri":"tool:place_order@stable","target_hash":"`+v2Rec.Artifact.ContentHash+`","approver":"human:bob","reason":"manual verified"}`))
	unqW := httptest.NewRecorder()
	h2.ServeHTTP(unqW, unqReq)
	if unqW.Code != http.StatusOK {
		t.Fatalf("POST /v1/routes/unquarantine failed: %d %s", unqW.Code, unqW.Body.String())
	}
	rtUnq, _ := app2.Store.GetRoute("tool:place_order@stable")
	if rtUnq.Mode != string(model.RouteModeDirect) || rtUnq.PrimaryHash != v2Rec.Artifact.ContentHash {
		t.Fatalf("expected direct route to %s after unquarantine, got %+v", v2Rec.Artifact.ContentHash, rtUnq)
	}

	// 6. 回归校验：URL query 凭据脱敏 + 跨工具 Unquarantine 拒绝 + 畸形 JSON 400
	qReq := httptest.NewRequest(http.MethodPost, "/v1/vcr", strings.NewReader(`{"method":"POST","url":"https://api.sec.gov/v1/orders?api_key=sk-url-leak&item=nvda","status_code":200}`))
	qW := httptest.NewRecorder()
	h2.ServeHTTP(qW, qReq)
	if qW.Code != http.StatusCreated || strings.Contains(qW.Body.String(), "sk-url-leak") {
		t.Fatalf("expected query credential redacted in VCR, got %d %s", qW.Code, qW.Body.String())
	}

	// 跨工具 Unquarantine 必须被拒绝
	_ = app2.Store.PutRoute(v1.AliasRoute{
		AliasURI:    "tool:place_order@stable",
		ToolName:    "tool:place_order",
		PrimaryHash: v1Rec.Artifact.ContentHash,
		Mode:        string(model.RouteModeQuarantinedOpen),
		SideEffect:  v1.SideEffectNonIdempotent,
	})
	app2.Router.SyncFromStore()
	var seedHash string
	for _, item := range app2.Ledger.ListArtifacts() {
		if item.Artifact.Name == "tool:search_financial_report" {
			seedHash = item.Artifact.ContentHash
			break
		}
	}
	if _, err := app2.Router.Unquarantine(context.Background(), "tool:place_order@stable", seedHash, "human:bob", "cross tool"); err == nil {
		t.Fatal("expected Unquarantine to reject cross-tool target_hash")
	}

	// 畸形 JSON 到 /approve 必须返回 400
	badApr := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+approvals[0].ID+"/approve", strings.NewReader(`{bad-json`))
	badAprW := httptest.NewRecorder()
	h2.ServeHTTP(badAprW, badApr)
	if badAprW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed JSON approve body, got %d", badAprW.Code)
	}
}

func TestEmbeddedConsoleZeroExternalDepsAndSyntax(t *testing.T) {
	html := string(console.IndexHTML)

	// 剥离 <script>...</script> 内嵌演示数据后再校验外链，避免把 mock URL 误判为页面外部资源引用
	scriptBlockRe := regexp.MustCompile(`(?is)<script[^>]*>(.*?)</script>`)
	htmlNoScripts := scriptBlockRe.ReplaceAllString(html, "")
	extPatterns := []*regexp.Regexp{
		regexp.MustCompile(`(?is)<(?:script|img|iframe|link)\b[^>]*\b(?:src|href)\s*=\s*['"]?\s*(?:https?:|//)`),
		regexp.MustCompile(`(?is)@import\s+(?:url\s*\(\s*)?['"]?\s*(?:https?:|//)`),
		regexp.MustCompile(`(?is)url\(\s*['"]?\s*(?:https?:|//)`),
	}
	for _, re := range extPatterns {
		if m := re.FindString(htmlNoScripts); m != "" {
			t.Fatalf("console index.html must remain 100%% zero-external-link, found: %q", m)
		}
	}

	for _, marker := range []string{"computeLineDiff", "buildSkillDAGSVG", "setLang", "toggleCollapse", "toggleRuntimeMode", "saveRouteEdit", "confirmDeleteSingle", "runConsoleCommand"} {
		if !strings.Contains(html, marker) {
			t.Fatalf("console index.html missing expected marker %q", marker)
		}
	}

	matches := scriptBlockRe.FindAllStringSubmatch(html, -1)
	if len(matches) == 0 {
		t.Fatal("missing inline <script> block in console index.html")
	}
	if nodeBin, err := exec.LookPath("node"); err == nil {
		tmpDir := t.TempDir()
		for i, m := range matches {
			tmpJS := filepath.Join(tmpDir, "console_check_"+string(rune('0'+i))+".js")
			if err := os.WriteFile(tmpJS, []byte(m[1]), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(nodeBin, "--check", tmpJS).CombinedOutput(); err != nil {
				t.Fatalf("console JS syntax check failed (block %d): %v\n%s", i, err, string(out))
			}
		}

		// 轻量运行时单测：验证 esc / computeLineDiff / 环状 DAG & 原型链键名安全性 / 中英文切换 / 卡片折叠
		runtimeHarness := `
const assert = require("assert");
const elements = new Map();
function makeEl(id) {
  return {
    id, value: "", textContent: "", innerHTML: "", className: "",
    style: {}, title: "", placeholder: "", disabled: false,
    classList: { toggle() {}, add() {}, remove() {} },
    scrollIntoView() {}
  };
}
global.document = {
  documentElement: { lang: "zh-CN", setAttribute() {} },
  title: "",
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  }
};
global.window = { location: { protocol: "file:", host: "local" } };
` + matches[0][1] + `
assert.strictEqual(esc("<script>'\"&"), "&lt;script&gt;&#39;&quot;&amp;");
const diffOps = computeLineDiff(["a", "b", "c"], ["a", "x", "c", "d"]);
assert.strictEqual(diffOps.filter(o => o.type === "del").length, 1);
assert.strictEqual(diffOps.filter(o => o.type === "add").length, 2);
assert.deepStrictEqual(computeLineDiff([], []), []);

const dagHTML = buildSkillDAGSVG({
  name: "cycle-skill",
  nodes: [
    { id: "toString", tool_ref: "tool:a@stable", depends_on: ["constructor", "missing_node"] },
    { id: "constructor", tool_ref: "tool:b@stable", depends_on: ["toString"] }
  ]
});
assert(dagHTML.includes("cycle detected"), "expected cycle warning in SVG");
assert(dagHTML.includes("missing_node"), "expected missing dependency warning in SVG");

setLang("en");
assert.strictEqual(state.lang, "en");
assert.strictEqual(elements.get("modesViewTitle").textContent, "Modes & Flags");
setLang("zh");
assert.strictEqual(elements.get("modesViewTitle").textContent, "模式与开关");

const before = state.collapsed.modes_demo;
toggleCollapse("modes_demo");
assert.strictEqual(state.collapsed.modes_demo, !before);
`
		tmpRun := filepath.Join(tmpDir, "console_runtime_test.js")
		if err := os.WriteFile(tmpRun, []byte(runtimeHarness), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(nodeBin, tmpRun).CombinedOutput(); err != nil {
			t.Fatalf("console JS runtime unit check failed: %v\n%s", err, string(out))
		}
	}
}

func TestConsoleManagementAPIsAndRuntimeModes(t *testing.T) {
	application, err := NewAllInOne(config.DefaultDevConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer application.Close(context.Background())
	h := application.Handler()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		var rBody *bytes.Buffer
		if body != "" {
			rBody = bytes.NewBufferString(body)
		} else {
			rBody = &bytes.Buffer{}
		}
		req := httptest.NewRequest(method, path, rBody)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. 查询种子制品哈希
	arts := application.Ledger.ListArtifacts()
	if len(arts) == 0 {
		t.Fatal("expected seeded artifact")
	}
	seedHash := arts[0].Artifact.ContentHash

	// 2. 新增路由 -> PATCH 模式与权重 -> 被引用制品删除返回 409 -> 删除路由 -> 未引用检查
	rAdd := doReq(http.MethodPost, "/v1/routes", fmt.Sprintf(`{"alias_uri":"tool:search_financial_report@canary","primary_hash":%q,"mode":"direct"}`, seedHash))
	if rAdd.Code != http.StatusCreated {
		t.Fatalf("POST /v1/routes failed: %d %s", rAdd.Code, rAdd.Body.String())
	}
	rPatch := doReq(http.MethodPatch, "/v1/routes", `{"alias_uri":"tool:search_financial_report@canary","mode":"canary_split","canary_weight":35}`)
	if rPatch.Code != http.StatusOK || !strings.Contains(rPatch.Body.String(), `"canary_weight":35`) {
		t.Fatalf("PATCH /v1/routes failed: %d %s", rPatch.Code, rPatch.Body.String())
	}
	rDelRef := doReq(http.MethodDelete, "/v1/tools/"+seedHash, "")
	if rDelRef.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting referenced artifact, got %d %s", rDelRef.Code, rDelRef.Body.String())
	}
	rDelRt := doReq(http.MethodDelete, "/v1/routes?alias_uri=tool:search_financial_report@canary", "")
	if rDelRt.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/routes failed: %d %s", rDelRt.Code, rDelRt.Body.String())
	}

	// 3. 提交未引用制品 -> 废弃 -> 物理删除
	rNewArt := doReq(http.MethodPost, "/v1/tools", `{"name":"tool:temp_calc","actor_role":"human","created_by":"human:dev","side_effect_level":"read_only","payload":{"entrypoint":"main:execute","source_code":"def execute(p): return {}"}}`)
	if rNewArt.Code != http.StatusCreated {
		t.Fatalf("POST /v1/tools failed: %d %s", rNewArt.Code, rNewArt.Body.String())
	}
	var artRec store.ArtifactRecord
	_ = json.Unmarshal(rNewArt.Body.Bytes(), &artRec)
	tmpHash := artRec.Artifact.ContentHash
	if rDelTmp := doReq(http.MethodDelete, "/v1/tools/"+tmpHash, ""); rDelTmp.Code != http.StatusOK {
		t.Fatalf("DELETE unreferenced artifact failed: %d %s", rDelTmp.Code, rDelTmp.Body.String())
	}
	if rDep := doReq(http.MethodPost, "/v1/tools/"+seedHash+"/deprecate", ""); rDep.Code != http.StatusOK || !strings.Contains(rDep.Body.String(), `"deprecated"`) {
		t.Fatalf("POST deprecate failed: %d %s", rDep.Code, rDep.Body.String())
	}

	// 4. Skill / Approval / Incident / Outbox 删除
	if rSk := doReq(http.MethodPost, "/v1/skills", `{"name":"skill:tmp","nodes":[{"id":"s1","tool_ref":"tool:search_financial_report@stable"}]}`); rSk.Code != http.StatusCreated {
		t.Fatalf("POST /v1/skills failed: %d %s", rSk.Code, rSk.Body.String())
	}
	if rDelSk := doReq(http.MethodDelete, "/v1/skills/skill:tmp", ""); rDelSk.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/skills failed: %d %s", rDelSk.Code, rDelSk.Body.String())
	}
	_ = application.Store.PutApproval(v1.ApprovalRequest{ID: "apr-t1", ToolName: "tool:x", Status: "pending"})
	if rDelAp := doReq(http.MethodDelete, "/v1/approvals/apr-t1", ""); rDelAp.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/approvals failed: %d %s", rDelAp.Code, rDelAp.Body.String())
	}
	_ = application.Store.PutSnapshot(v1.ForensicSnapshot{IncidentID: "inc-t1", ToolName: "tool:x"})
	_ = application.Store.PutEvolutionRun(v1.EvolutionRun{RunID: "run-t1", ToolName: "tool:x", SnapshotID: "inc-t1", State: "open"})
	if rDelRun := doReq(http.MethodDelete, "/v1/incidents/runs/run-t1?delete_snapshot=true", ""); rDelRun.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/incidents/runs failed: %d %s", rDelRun.Code, rDelRun.Body.String())
	}
	if _, ok := application.Store.GetSnapshot("inc-t1"); ok {
		t.Fatal("expected linked snapshot deleted")
	}
	if ob := application.Store.ListOutbox(); len(ob) > 0 {
		if rDelOb := doReq(http.MethodDelete, "/v1/outbox/"+ob[0].Event.ID, ""); rDelOb.Code != http.StatusOK {
			t.Fatalf("DELETE /v1/outbox failed: %d %s", rDelOb.Code, rDelOb.Body.String())
		}
	}

	// 5. 运行时模式热切换 + read_only_mode 返回 423 Locked + 拒绝热切 egress_proxy
	rModes := doReq(http.MethodGet, "/v1/runtime/modes", "")
	if rModes.Code != http.StatusOK || !strings.Contains(rModes.Body.String(), `"storage_driver"`) {
		t.Fatalf("GET /v1/runtime/modes failed: %d %s", rModes.Code, rModes.Body.String())
	}
	rEgress := doReq(http.MethodPost, "/v1/runtime/modes", `{"egress_proxy":true}`)
	if rEgress.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 toggling egress_proxy, got %d %s", rEgress.Code, rEgress.Body.String())
	}
	rToggle := doReq(http.MethodPost, "/v1/runtime/modes", `{"auto_heal":false,"pii_redaction":false,"read_only_mode":true,"outbox_relay":false,"policy_live_delivery":true,"demo_upstream_v2":true,"demo_force_unsafe":true}`)
	if rToggle.Code != http.StatusOK {
		t.Fatalf("POST /v1/runtime/modes failed: %d %s", rToggle.Code, rToggle.Body.String())
	}
	if application.Darwin.AutoHealEnabled() || application.Telemetry.PIIRedactionEnabled() || !application.ReadOnlyMode() ||
		application.OutboxRelay.Running() || !application.Policy.LiveDeliveryEnabled() || !application.Runner.UpstreamSchemaV2Mode() || !application.Provider.ForceUnsafe() {
		t.Fatalf("runtime modes did not apply properly: %s", rToggle.Body.String())
	}
	rLocked := doReq(http.MethodPost, "/v1/routes", fmt.Sprintf(`{"alias_uri":"tool:x@stable","primary_hash":%q}`, seedHash))
	if rLocked.Code != http.StatusLocked {
		t.Fatalf("expected 423 Locked under read_only_mode, got %d %s", rLocked.Code, rLocked.Body.String())
	}
	rUnlock := doReq(http.MethodPost, "/v1/runtime/modes", `{"read_only_mode":false,"outbox_relay":true}`)
	if rUnlock.Code != http.StatusOK || application.ReadOnlyMode() || !application.OutboxRelay.Running() {
		t.Fatalf("expected read_only_mode disabled & outbox_relay restarted: %d %s", rUnlock.Code, rUnlock.Body.String())
	}
}
