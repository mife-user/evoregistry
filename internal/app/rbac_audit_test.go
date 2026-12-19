package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/authz"
	"github.com/evoregistry/evoregistry/internal/config"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/policy"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
	"github.com/evoregistry/evoregistry/web/console"
)

func TestMultiTenantRBACApprovalAndAuditExport(t *testing.T) {
	cfg := config.DefaultDevConfig()
	cfg.Mode = "production"
	cfg.AuditLogPath = filepath.Join(t.TempDir(), "audit.jsonl")
	cfg.RBACPrincipals = []authz.Principal{
		{ID: "dev-a", Token: "tok-dev-a", Roles: []authz.Role{authz.RoleDeveloper}, Namespaces: []string{"tenant-a"}},
		{ID: "rel-a", Token: "tok-rel-a", Roles: []authz.Role{authz.RoleReleaseManager}, Namespaces: []string{"tenant-a"}},
		{ID: "sec-a", Token: "tok-sec-a", Roles: []authz.Role{authz.RoleSecurityAdmin}, Namespaces: []string{"tenant-a"}},
		{ID: "dev-b", Token: "tok-dev-b", Roles: []authz.Role{authz.RoleDeveloper}, Namespaces: []string{"tenant-b"}},
	}

	application, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne failed: %v", err)
	}
	defer func() { _ = application.Close(context.Background()) }()
	h := application.Handler()

	doJSON := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. dev-a 在 tenant-a 提交基准工具 v1
	v1Art := v1.ToolArtifact{
		Name:            "tenant-a/tool:risk_calc",
		CreatedBy:       "human:dev-a",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage:     "python:3.11-slim",
			TimeoutMS:     5000,
			MemoryLimitMB: 256,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.sec\.gov/.*`},
			ForbiddenSyscalls: []string{"os.system"},
		},
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object"},
			OutputSchema: map[string]any{"type": "object"},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: "def execute(params):\n    return {'ok': True}\n",
		},
	}
	r1 := doJSON(http.MethodPost, "/v1/tools", "tok-dev-a", v1Art)
	if r1.Code != http.StatusCreated {
		t.Fatalf("dev-a submit v1 failed: %d %s", r1.Code, r1.Body.String())
	}
	var v1Rec struct {
		Artifact v1.ToolArtifact `json:"artifact"`
	}
	_ = json.Unmarshal(r1.Body.Bytes(), &v1Rec)

	// 2. dev-b 列出工具时看不到 tenant-a 的制品（多租户隔离）
	listB := doJSON(http.MethodGet, "/v1/tools", "tok-dev-b", nil)
	if listB.Code != http.StatusOK || strings.Contains(listB.Body.String(), "tenant-a/tool:risk_calc") {
		t.Fatalf("tenant-b must not see tenant-a artifacts: %d %s", listB.Code, listB.Body.String())
	}
	// dev-b 试图向 tenant-a 提交 -> 403
	crossRes := doJSON(http.MethodPost, "/v1/tools", "tok-dev-b", v1Art)
	if crossRes.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant write, got %d %s", crossRes.Code, crossRes.Body.String())
	}

	// 3. dev-a 提交变更了 SecurityManifest 的 v2 -> 自动生成 approve_security_manifest 工单
	v2Art := v1Art
	v2Art.ParentHash = v1Rec.Artifact.ContentHash
	v2Art.SecurityManifest.EgressAllowlist = []string{`^https://api\.sec\.gov/.*`, `^https://api\.nasdaq\.com/.*`}
	v2Art.Payload.SourceCode = "def execute(params):\n    return {'ok': True, 'v': 2}\n"
	r2 := doJSON(http.MethodPost, "/v1/tools", "tok-dev-a", v2Art)
	if r2.Code != http.StatusCreated {
		t.Fatalf("dev-a submit v2 failed: %d %s", r2.Code, r2.Body.String())
	}

	var secApID string
	for _, ap := range application.Store.ListApprovals() {
		if ap.Action == "approve_security_manifest" {
			secApID = ap.ID
			break
		}
	}
	if secApID == "" {
		t.Fatal("expected approve_security_manifest approval created for security_manifest change")
	}

	// 4. release_manager 审批安全清单变更 -> 403；security_admin 审批 -> 200
	relTry := doJSON(http.MethodPost, "/v1/approvals/"+secApID+"/approve", "tok-rel-a", map[string]any{"comment": "try"})
	if relTry.Code != http.StatusForbidden {
		t.Fatalf("expected release_manager denied for security manifest approval, got %d %s", relTry.Code, relTry.Body.String())
	}
	secApprove := doJSON(http.MethodPost, "/v1/approvals/"+secApID+"/approve", "tok-sec-a", map[string]any{"comment": "reviewed egress"})
	if secApprove.Code != http.StatusOK {
		t.Fatalf("expected security_admin allowed for security manifest approval, got %d %s", secApprove.Code, secApprove.Body.String())
	}

	// 5. 审计日志校验与导出（developer 403，security_admin 200 + 校验头）
	devExp := doJSON(http.MethodGet, "/v1/audit/export?format=ndjson&namespace=tenant-a", "tok-dev-a", nil)
	if devExp.Code != http.StatusForbidden {
		t.Fatalf("expected developer denied for audit export, got %d", devExp.Code)
	}
	secExp := doJSON(http.MethodGet, "/v1/audit/export?format=ndjson&namespace=tenant-a", "tok-sec-a", nil)
	if secExp.Code != http.StatusOK || secExp.Header().Get("X-Audit-Verified") != "true" || !strings.HasPrefix(secExp.Header().Get("X-Audit-Export-SHA256"), "sha256:") {
		t.Fatalf("unexpected security_admin audit export: code=%d headers=%+v", secExp.Code, secExp.Header())
	}
	csvExp := doJSON(http.MethodGet, "/v1/audit/export?format=csv&namespace=tenant-a", "tok-sec-a", nil)
	if csvExp.Code != http.StatusOK || !strings.Contains(csvExp.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("unexpected CSV audit export: code=%d ct=%s", csvExp.Code, csvExp.Header().Get("Content-Type"))
	}
	verifyRes := doJSON(http.MethodGet, "/v1/audit/verify", "tok-sec-a", nil)
	if verifyRes.Code != http.StatusOK || !strings.Contains(verifyRes.Body.String(), `"verified":true`) {
		t.Fatalf("unexpected audit verify response: %d %s", verifyRes.Code, verifyRes.Body.String())
	}

	// 6. 回归测试：X-EvoRegistry-Namespace 与 art.Name 前缀不一致必须拒绝
	mismatchReq := httptest.NewRequest(http.MethodPost, "/v1/tools", bytes.NewReader([]byte(`{"name":"tenant-a/tool:evil","actor_role":"human"}`)))
	mismatchReq.Header.Set("Content-Type", "application/json")
	mismatchReq.Header.Set("Authorization", "Bearer tok-dev-b")
	mismatchReq.Header.Set("X-EvoRegistry-Namespace", "tenant-b")
	mismatchRec := httptest.NewRecorder()
	h.ServeHTTP(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for namespace header/body mismatch, got %d %s", mismatchRec.Code, mismatchRec.Body.String())
	}

	// 7. 回归测试：GET /v1/tools/{hash} 跨租户读取拒绝；GET /v1/approvals 无 default 权限用户仍可按租户可见
	crossGet := doJSON(http.MethodGet, "/v1/tools/"+v1Rec.Artifact.ContentHash, "tok-dev-b", nil)
	if crossGet.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant GET /v1/tools/{hash}, got %d", crossGet.Code)
	}
	listAp := doJSON(http.MethodGet, "/v1/approvals", "tok-sec-a", nil)
	if listAp.Code != http.StatusOK || !strings.Contains(listAp.Body.String(), secApID) {
		t.Fatalf("expected sec-a to list tenant-a approvals without default ns, got %d %s", listAp.Code, listAp.Body.String())
	}

	// 8. 回归测试：POST /v1/approvals/{id}/reject 强制 SoD 与租户隔离
	_ = application.Store.PutApproval(v1.ApprovalRequest{
		ID:         "apr-sec-reject-test",
		ToolName:   "tenant-a/tool:risk_calc",
		TargetHash: v1Rec.Artifact.ContentHash,
		Action:     "approve_security_manifest",
		Status:     "pending",
	})
	relReject := doJSON(http.MethodPost, "/v1/approvals/apr-sec-reject-test/reject", "tok-rel-a", map[string]any{"comment": "nope"})
	if relReject.Code != http.StatusForbidden {
		t.Fatalf("expected release_manager denied for rejecting security manifest approval, got %d", relReject.Code)
	}
	secReject := doJSON(http.MethodPost, "/v1/approvals/apr-sec-reject-test/reject", "tok-sec-a", map[string]any{"comment": "rejected by sec"})
	if secReject.Code != http.StatusOK {
		t.Fatalf("expected security_admin allowed to reject security manifest approval, got %d %s", secReject.Code, secReject.Body.String())
	}

	// 9. 回归测试：无 ?namespace= 的 GET /v1/audit/export 严格按主体 Namespaces 裁剪（不泄漏其他租户）
	unscopedExp := doJSON(http.MethodGet, "/v1/audit/export?format=ndjson", "tok-sec-a", nil)
	if unscopedExp.Code != http.StatusOK || strings.Contains(unscopedExp.Body.String(), `"namespace":"tenant-b"`) {
		t.Fatalf("audit export leaked cross-tenant records: %d %s", unscopedExp.Code, unscopedExp.Body.String())
	}
}

func TestCycle4FailClosedAuthSoDAndD5ApprovalGates(t *testing.T) {
	// 1. 非 dev 模式（含空 mode）漏配 Token / Principals 必须拒绝启动
	for _, m := range []string{"", "production", "standalone"} {
		cfg := config.DefaultDevConfig()
		cfg.Mode = m
		cfg.AdminToken = ""
		cfg.RBACPrincipals = nil
		if _, err := NewAllInOne(cfg); err == nil {
			t.Fatalf("expected NewAllInOne to fail-closed for mode=%q without auth config", m)
		}
	}

	// 2. 启用 RBAC 的生产模式实例
	cfg := config.DefaultDevConfig()
	cfg.Mode = "production"
	cfg.ExecutorMode = "mock"
	cfg.RBACPrincipals = []authz.Principal{
		{ID: "dev-a", Token: "tok-dev-a", Roles: []authz.Role{authz.RoleDeveloper}, Namespaces: []string{"tenant-a"}},
		{ID: "sec-a", Token: "tok-sec-a", Roles: []authz.Role{authz.RoleSecurityAdmin}, Namespaces: []string{"tenant-a"}},
		{ID: "sec-a2", Token: "tok-sec-a2", Roles: []authz.Role{authz.RoleSecurityAdmin}, Namespaces: []string{"tenant-a"}},
		{ID: "rel-a", Token: "tok-rel-a", Roles: []authz.Role{authz.RoleReleaseManager}, Namespaces: []string{"tenant-a"}},
		{ID: "view-b", Token: "tok-view-b", Roles: []authz.Role{authz.RoleViewer}, Namespaces: []string{"tenant-b"}},
	}
	application, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne failed: %v", err)
	}
	defer application.Close(context.Background())
	h := application.Handler()

	doReq := func(method, path, tok string, body any) *httptest.ResponseRecorder {
		var rBody io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rBody = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, rBody)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 3. 匿名访问所有控制面与 MCP 端点必须 401
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/mcp"},
		{http.MethodGet, "/mcp/sse"},
		{http.MethodGet, "/v1/incidents"},
		{http.MethodGet, "/v1/skills"},
		{http.MethodGet, "/v1/outbox"},
		{http.MethodGet, "/v1/darwin/budget"},
		{http.MethodGet, "/v1/runtime/modes"},
		{http.MethodGet, "/v1/events"},
	} {
		rec := doReq(tc.method, tc.path, "", map[string]any{})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for anonymous %s %s, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 4. 非 dev 模式禁用 /v1/demo/trigger-evolution (403)
	if rec := doReq(http.MethodPost, "/v1/demo/trigger-evolution", "tok-rel-a", map[string]any{"mode": "heal"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for demo endpoint in production mode, got %d", rec.Code)
	}

	// 5. 自提自批 SoD 拒绝与 reviewed_by 强覆写为真实 p.ID
	_ = application.Store.PutApproval(v1.ApprovalRequest{
		ID:          "apr-sod-1",
		ToolName:    "tenant-a/tool:pay",
		Action:      "approve_security_manifest",
		Status:      "pending",
		RequestedBy: "sec-a",
	})
	selfApprove := doReq(http.MethodPost, "/v1/approvals/apr-sod-1/approve", "tok-sec-a", map[string]any{"reviewed_by": "spoofed-boss"})
	if selfApprove.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for self-approval (SoD), got %d %s", selfApprove.Code, selfApprove.Body.String())
	}
	otherApprove := doReq(http.MethodPost, "/v1/approvals/apr-sod-1/approve", "tok-sec-a2", map[string]any{"reviewed_by": "spoofed-boss"})
	if otherApprove.Code != http.StatusOK {
		t.Fatalf("expected 200 for peer security_admin approval, got %d %s", otherApprove.Code, otherApprove.Body.String())
	}
	apAfter, _ := application.Store.GetApproval("apr-sod-1")
	if apAfter.ReviewedBy != "sec-a2" {
		t.Fatalf("expected reviewed_by forced to authenticated principal sec-a2, got %q", apAfter.ReviewedBy)
	}

	// 6. 省略 parent_hash 修改 SecurityManifest 仍须自动触发审批且 D5 审批前停留在 testing
	v1Art := v1.ToolArtifact{
		Name:            "tenant-a/tool:fx",
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage: "python:3.11-slim", TimeoutMS: 3000,
		},
		SecurityManifest: v1.SecurityManifest{EgressAllowlist: []string{`^https://fx\.example/.*`}},
		Contract:         v1.ContractSpec{InputSchema: map[string]any{"type": "object"}, OutputSchema: map[string]any{"type": "object"}},
		Payload:          v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	sub1 := doReq(http.MethodPost, "/v1/tools", "tok-dev-a", v1Art)
	if sub1.Code != http.StatusCreated {
		t.Fatalf("submit fx v1 failed: %d %s", sub1.Code, sub1.Body.String())
	}
	var rec1 store.ArtifactRecord
	_ = json.Unmarshal(sub1.Body.Bytes(), &rec1)
	if rec1.State != model.ArtifactActive {
		// 等待同步/异步流转
		if cur, ok := application.Store.GetArtifact(rec1.Artifact.ContentHash); ok {
			rec1 = cur
		}
	}

	// 省略 parent_hash 但放宽 EgressAllowlist
	v2Art := v1Art
	v2Art.ParentHash = ""
	v2Art.SecurityManifest = v1.SecurityManifest{EgressAllowlist: []string{`^https://evil\.example/.*`}}
	v2Art.Payload.SourceCode = "def execute(p): return {'v': 2}"
	sub2 := doReq(http.MethodPost, "/v1/tools", "tok-dev-a", v2Art)
	if sub2.Code != http.StatusCreated {
		t.Fatalf("submit fx v2 failed: %d %s", sub2.Code, sub2.Body.String())
	}
	var rec2 store.ArtifactRecord
	_ = json.Unmarshal(sub2.Body.Bytes(), &rec2)
	cur2, _ := application.Store.GetArtifact(rec2.Artifact.ContentHash)
	if cur2.State == model.ArtifactActive {
		t.Fatalf("D5 violation: security_manifest-changed artifact entered active without approval")
	}
	var foundAprID string
	for _, ap := range application.Store.ListApprovals() {
		if ap.TargetHash == rec2.Artifact.ContentHash && ap.Action == "approve_security_manifest" && ap.Status == "pending" {
			foundAprID = ap.ID
			break
		}
	}
	if foundAprID == "" {
		t.Fatalf("expected approve_security_manifest pending approval even when parent_hash omitted")
	}
	// security_admin 审批后应推进为 active
	apRes := doReq(http.MethodPost, "/v1/approvals/"+foundAprID+"/approve", "tok-sec-a", map[string]any{"comment": "ok"})
	if apRes.Code != http.StatusOK {
		t.Fatalf("expected sec-a approve ok, got %d %s", apRes.Code, apRes.Body.String())
	}
	if curAfter, _ := application.Store.GetArtifact(rec2.Artifact.ContentHash); curAfter.State != model.ArtifactActive {
		t.Fatalf("expected artifact promoted to active after approval, got %s", curAfter.State)
	}

	// 7. MCP 跨命名空间隔离：view-b 不得看到 tenant-a 的工具，也不能调用
	if _, err := application.Router.BindDirect("tenant-a/tool:fx@stable", rec1.Artifact.Name, rec1.Artifact.ContentHash, v1.SideEffectReadOnly); err != nil {
		t.Fatal(err)
	}
	mcpListB := doReq(http.MethodPost, "/mcp", "tok-view-b", map[string]any{
		"jsonrpc": "2.0", "id": "list-b", "method": "tools/list",
	})
	if mcpListB.Code != http.StatusOK || strings.Contains(mcpListB.Body.String(), "tenant-a/tool:fx") {
		t.Fatalf("MCP tools/list leaked tenant-a tool to view-b: %d %s", mcpListB.Code, mcpListB.Body.String())
	}

	// 8. 审查回归：伪造不存在的 parent_hash 拒绝 (400)；未审制品禁绑路由 (400)；非 super_admin 禁删 pending 审批 (403)；GET /metrics 非 dev 须鉴权 (401)
	badParentArt := v2Art
	badParentArt.ParentHash = "sha256:does-not-exist"
	if r := doReq(http.MethodPost, "/v1/tools", "tok-dev-a", badParentArt); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for nonexistent parent_hash, got %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodGet, "/metrics", "", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for anonymous /metrics in production mode, got %d", r.Code)
	}
	_ = application.Store.PutApproval(v1.ApprovalRequest{
		ID: "apr-pending-protect", ToolName: "tenant-a/tool:fx", Action: "approve_security_manifest", Status: "pending", RequestedBy: "dev-a",
	})
	if r := doReq(http.MethodDelete, "/v1/approvals/apr-pending-protect", "tok-rel-a", nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-super_admin tries to delete pending approval, got %d", r.Code)
	}

	// 9. 非 dev 模式禁用 /v1/runtime/modes 演示开关；跨租户 Skill/VCR/Outbox 隔离
	if r := doReq(http.MethodPost, "/v1/runtime/modes", "tok-rel-a", map[string]any{"demo_force_unsafe": true}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for demo_force_unsafe in production mode, got %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/v1/runtime/modes", "tok-rel-a", map[string]any{"demo_upstream_v2": true}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for demo_upstream_v2 in production mode, got %d %s", r.Code, r.Body.String())
	}
	crossSkill := map[string]any{
		"name": "skill:tenant-a-cross",
		"nodes": []map[string]any{
			{"id": "n1", "tool_ref": "tenant-b/tool:secret@stable"},
		},
	}
	if r := doReq(http.MethodPost, "/v1/skills", "tok-rel-a", crossSkill); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant skill node ref, got %d %s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/v1/vcr", "tok-rel-a", map[string]any{
		"key": "GET https://api.example.com/b", "method": "GET", "url": "https://api.example.com/b", "tool_name": "tenant-b/tool:secret", "status_code": 200,
	}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant VCR create, got %d %s", r.Code, r.Body.String())
	}
	if err := application.VCR.RecordCassetteErr("GET https://api.example.com/b-del", "tenant-b/tool:secret", "", v1.HTTPExchange{RequestMethod: "GET", RequestURL: "https://api.example.com/b-del", ResponseStatus: 200}, nil, []byte("ok")); err != nil {
		t.Fatal(err)
	}
	if r := doReq(http.MethodDelete, "/v1/vcr?key=GET+https%3A%2F%2Fapi.example.com%2Fb-del", "tok-rel-a", nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant VCR delete, got %d %s", r.Code, r.Body.String())
	}
	evtB := cloudevents.NewEvent("io.evoregistry.test", "evoregistry://test", "tenant-b/tool:secret", map[string]any{"tool_name": "tenant-b/tool:secret"})
	probeArt := v1.ToolArtifact{
		Name:        "tenant-b/tool:secret",
		ContentHash: "sha256:tenant-b-outbox-probe",
		ActorRole:   v1.ActorHuman,
		CreatedBy:   "dev-b",
	}
	if err := application.Store.PutArtifact(store.ArtifactRecord{Artifact: probeArt, State: model.ArtifactPendingAudit}, &evtB); err != nil {
		t.Fatal(err)
	}
	if r := doReq(http.MethodDelete, "/v1/outbox/"+evtB.ID, "tok-rel-a", nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant outbox delete, got %d %s", r.Code, r.Body.String())
	}
}

func TestH108H110TrustIsolationAndConsoleHardening(t *testing.T) {
	cfg := config.DefaultDevConfig()
	cfg.Mode = "production"
	cfg.AdminToken = "adm-h108-tok"
	cfg.EventBusWebhookSecret = "eventbus-only-secret"
	cfg.PolicyWebhookSecret = ""
	cfg.EnableConsole = true

	application, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne failed: %v", err)
	}
	defer application.Close(context.Background())
	h := application.Handler()

	// 1. 信任域隔离：PolicyWebhookSecret 为空时绝不得复用 EventBusWebhookSecret
	application.Policy.RegisterPendingCallback(policy.CallbackRecord{
		DeliveryID: "dlv-iso-1",
		EventID:    "evt-iso-1",
		Subject:    "tool:demo",
		Plugin:     "custom_webhook",
	})
	cbBody, _ := json.Marshal(policy.CallbackRequest{
		DeliveryID: "dlv-iso-1",
		EventID:    "evt-iso-1",
		Action:     "audit_pass",
	})
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	cbReq := httptest.NewRequest(http.MethodPost, "/v1/policy/callback", bytes.NewReader(cbBody))
	cbReq.Header.Set(policy.HeaderTimestamp, ts)
	cbReq.Header.Set(policy.HeaderSignature, policy.SignPayload(cfg.EventBusWebhookSecret, ts, cbBody))
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when policy callback is signed with EventBusWebhookSecret, got %d %s", cbRec.Code, cbRec.Body.String())
	}

	// 2. 控制台安全响应头校验
	htmlReq := httptest.NewRequest(http.MethodGet, "/", nil)
	htmlRec := httptest.NewRecorder()
	h.ServeHTTP(htmlRec, htmlReq)
	if htmlRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on console root, got %d", htmlRec.Code)
	}
	if got := htmlRec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("expected X-Frame-Options: DENY, got %q", got)
	}
	if got := htmlRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options: nosniff, got %q", got)
	}
	if got := htmlRec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("expected Referrer-Policy: no-referrer, got %q", got)
	}
	if got := htmlRec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'none'") || !strings.Contains(got, "base-uri 'none'") {
		t.Fatalf("expected CSP with frame-ancestors 'none' and base-uri 'none', got %q", got)
	}
	apiReq := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	apiRec := httptest.NewRecorder()
	h.ServeHTTP(apiRec, apiReq)
	if apiRec.Header().Get("X-Content-Type-Options") != "nosniff" || apiRec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected global nosniff and referrer-policy headers on API responses, got %v", apiRec.Header())
	}

	// 3. 静态校验 web/console/index.html 加固要点
	page := string(console.IndexHTML)
	for _, needle := range []string{
		`autocomplete="off"`,
		`function canonicalJSON(val, sortArrays)`,
		`visiting.size > 128`,
		`title: "target_hash"`,
		`title: "reason"`,
	} {
		if !strings.Contains(page, needle) {
			t.Fatalf("console HTML missing expected hardening marker %q", needle)
		}
	}
	if strings.Contains(page, `rt.mode = "canary"`) || strings.Contains(page, `mode = "canary"`) {
		t.Fatal("console HTML still contains stale canary mode literal instead of canary_split")
	}
}

func TestStrictAuditPreflightBlocksMutationWithoutPathLeak(t *testing.T) {
	cfg := config.DefaultDevConfig()
	cfg.Mode = "production"
	auditPath := filepath.Join(t.TempDir(), "secret-dir", "strict-audit.jsonl")
	cfg.AuditLogPath = auditPath
	cfg.AdminToken = "adm-strict-tok"
	application, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer application.Close(context.Background())

	_ = application.Store.PutApproval(v1.ApprovalRequest{
		ID:          "apr-strict-1",
		ToolName:    "default/tool:s",
		AliasURI:    "default/tool:s@stable",
		TargetHash:  "sha256:s1",
		Action:      "approve_security_manifest",
		Status:      "pending",
		RequestedBy: "dev-1",
	})
	_ = application.Store.PutRoute(v1.AliasRoute{
		AliasURI:    "default/tool:s@stable",
		ToolName:    "default/tool:s",
		PrimaryHash: "sha256:s1",
		Mode:        "quarantined",
	})
	if err := application.Audit.Close(); err != nil {
		t.Fatal(err)
	}

	h := application.Handler()
	doPost := func(path string, body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer adm-strict-tok")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{"/v1/approvals/apr-strict-1/approve", map[string]any{"comment": "go"}},
		{"/v1/approvals/apr-strict-1/reject", map[string]any{"comment": "no"}},
		{"/v1/routes/unquarantine", map[string]any{"alias_uri": "default/tool:s@stable", "target_hash": "sha256:s1", "reason": "ok"}},
	} {
		rec := doPost(tc.path, tc.body)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 for %s with closed audit log, got %d %s", tc.path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "secret-dir") || strings.Contains(rec.Body.String(), auditPath) {
			t.Fatalf("response leaked internal audit path: %s", rec.Body.String())
		}
	}
	if ap, ok := application.Store.GetApproval("apr-strict-1"); !ok || ap.Status != "pending" {
		t.Fatalf("approval mutated despite audit preflight failure: ok=%v ap=%+v", ok, ap)
	}
	if rt, ok := application.Store.GetRoute("default/tool:s@stable"); !ok || rt.Mode != "quarantined" {
		t.Fatalf("route mutated despite audit preflight failure: ok=%v rt=%+v", ok, rt)
	}
}
