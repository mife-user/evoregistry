package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evoregistry/evoregistry/internal/authz"
	"github.com/evoregistry/evoregistry/internal/config"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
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
}
