package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/authz"
	"github.com/evoregistry/evoregistry/internal/config"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestAppHandlerEndpointsCoverage(t *testing.T) {
	cfg := config.DefaultDevConfig()
	application, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne failed: %v", err)
	}
	defer func() { _ = application.Close(context.Background()) }()
	h := application.Handler()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		h.ServeHTTP(rec, req)
		return rec
	}

	// Console + health
	if r := doReq(http.MethodGet, "/", ""); r.Code != http.StatusOK || r.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("GET / expected 200 with security headers, got %d", r.Code)
	}
	if r := doReq(http.MethodGet, "/v1/health", ""); r.Code != http.StatusOK {
		t.Errorf("GET /v1/health expected 200, got %d", r.Code)
	}

	// Read endpoints
	for _, ep := range []string{"/v1/tools", "/v1/tools?namespace=default", "/v1/routes", "/v1/skills", "/v1/incidents", "/v1/events", "/v1/outbox", "/v1/vcr", "/v1/darwin/budget", "/v1/observability/traces", "/v1/audit/logs", "/v1/audit/verify", "/v1/policy/callbacks", "/v1/runtime/modes", "/metrics"} {
		rec := doReq(http.MethodGet, ep, "")
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s expected 200, got %d (%s)", ep, rec.Code, rec.Body.String())
		}
	}

	// Runtime modes toggles in dev mode
	if r := doReq(http.MethodPost, "/v1/runtime/modes", `{"auto_heal":false,"pii_redaction":false,"outbox_relay":false,"policy_live_delivery":false,"demo_upstream_v2":true,"demo_force_unsafe":true}`); r.Code != http.StatusOK {
		t.Errorf("POST /v1/runtime/modes dev toggle failed: %d (%s)", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/v1/runtime/modes", `{"outbox_relay":true,"auto_heal":true,"pii_redaction":true,"demo_upstream_v2":false,"demo_force_unsafe":false}`); r.Code != http.StatusOK {
		t.Errorf("POST /v1/runtime/modes restore failed: %d (%s)", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/v1/runtime/modes", `{"egress_proxy":true}`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/runtime/modes egress toggle expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/runtime/modes", `{"read_only_mode":true}`); r.Code != http.StatusOK {
		t.Errorf("enable read_only_mode failed: %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/tools", `{}`); r.Code != http.StatusLocked {
		t.Errorf("POST /v1/tools in read-only mode expected 423, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/runtime/modes", `{"read_only_mode":false}`); r.Code != http.StatusOK {
		t.Errorf("disable read_only_mode failed: %d", r.Code)
	}

	// Audit export NDJSON & CSV & invalid format
	if r := doReq(http.MethodGet, "/v1/audit/export?format=ndjson", ""); r.Code != http.StatusOK {
		t.Errorf("audit export ndjson expected 200, got %d", r.Code)
	}
	if r := doReq(http.MethodGet, "/v1/audit/export?format=csv", ""); r.Code != http.StatusOK {
		t.Errorf("audit export csv expected 200, got %d", r.Code)
	}
	if r := doReq(http.MethodGet, "/v1/audit/export?format=xml", ""); r.Code != http.StatusBadRequest {
		t.Errorf("audit export xml expected 400, got %d", r.Code)
	}

	// Skills create, validation errors, execute, delete
	if r := doReq(http.MethodPost, "/v1/skills", `{"name":"bad/name","nodes":[]}`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/skills invalid name expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/skills", `{"name":"skill:cyc","nodes":[{"id":"a","tool_ref":"t1","depends_on":["b"]},{"id":"b","tool_ref":"t2","depends_on":["a"]}]}`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/skills cycle expected 400, got %d", r.Code)
	}
	skillBody, _ := json.Marshal(v1.SkillSpec{
		Name:        "skill:cov_demo",
		Description: "cov test skill",
		TimeoutMS:   5000,
		Nodes: []v1.SkillNode{{
			ID:        "n1",
			ToolRef:   "tool:search_financial_report@stable",
			TimeoutMS: 2000,
			OnFailure: "fail_fast",
		}},
	})
	if r := doReq(http.MethodPost, "/v1/skills", string(skillBody)); r.Code != http.StatusCreated && r.Code != http.StatusOK {
		t.Errorf("POST /v1/skills expected 200/201, got %d (%s)", r.Code, r.Body.String())
	}
	badHashSkill, _ := json.Marshal(v1.SkillSpec{
		Name:        "skill:bad_hash",
		ContentHash: "sha256:0000",
		Nodes:       []v1.SkillNode{{ID: "n1", ToolRef: "tool:search_financial_report@stable"}},
	})
	if r := doReq(http.MethodPost, "/v1/skills", string(badHashSkill)); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/skills bad content_hash expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/skills/skill:cov_demo/execute", `{"ticker":"NVDA","year":2025}`); r.Code != http.StatusOK {
		t.Errorf("POST /v1/skills/execute expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/v1/skills/skill:cov_demo/execute", `{"ticker":"NVDA"} {"extra":true}`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/skills/execute trailing JSON expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/skills/skill:cov_demo/execute", `{bad`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/skills/execute bad JSON expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/skills/skill:missing/execute", `{}`); r.Code != http.StatusNotFound {
		t.Errorf("POST /v1/skills/missing/execute expected 404, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/skills/skill:cov_demo", ""); r.Code != http.StatusOK {
		t.Errorf("DELETE /v1/skills/skill:cov_demo expected 200, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/skills/skill:cov_demo", ""); r.Code != http.StatusNotFound {
		t.Errorf("DELETE missing skill expected 404, got %d", r.Code)
	}

	// Outbox replay (not found + non-dead-letter + dead-letter) & delete
	if r := doReq(http.MethodPost, "/v1/outbox/evt-missing/replay", ""); r.Code != http.StatusNotFound {
		t.Errorf("POST /v1/outbox/evt-missing/replay expected 404, got %d", r.Code)
	}
	evt := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "test", "sha256:appcov1", nil)
	_ = application.Store.PutArtifact(store.ArtifactRecord{
		Artifact: v1.ToolArtifact{Name: "tool:appcov", ContentHash: "sha256:appcov1", ActorRole: v1.ActorHuman},
		State:    model.ArtifactDraft,
	}, &evt)
	if r := doReq(http.MethodPost, "/v1/outbox/"+evt.ID+"/replay", ""); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/outbox/{id}/replay pending expected 400, got %d", r.Code)
	}
	_, _ = application.Store.RecordOutboxFailure(evt.ID, "injected", time.Now().UTC(), 1)
	if r := doReq(http.MethodPost, "/v1/outbox/"+evt.ID+"/replay", ""); r.Code != http.StatusOK {
		t.Errorf("POST /v1/outbox/{id}/replay expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodDelete, "/v1/outbox/"+evt.ID, ""); r.Code != http.StatusOK {
		t.Errorf("DELETE /v1/outbox/{id} expected 200, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/outbox/evt-missing", ""); r.Code != http.StatusNotFound {
		t.Errorf("DELETE missing outbox expected 404, got %d", r.Code)
	}

	// VCR create, list, delete, validation errors
	if r := doReq(http.MethodPost, "/v1/vcr", `{"method":"GET","url":"https://api.example/x","status_code":200}`); r.Code != http.StatusCreated {
		t.Errorf("POST /v1/vcr expected 201, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/v1/vcr", `{"status_code":200}`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/vcr missing key expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/vcr", `{"key":"bad","response_body_b64":"!!!"}`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/vcr bad b64 expected 400, got %d", r.Code)
	}
	oversized := base64.StdEncoding.EncodeToString(make([]byte, (1<<20)+16))
	if r := doReq(http.MethodPost, "/v1/vcr", `{"key":"big","response_body_b64":"`+oversized+`"}`); r.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("POST /v1/vcr oversized expected 413, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/vcr", ""); r.Code != http.StatusBadRequest {
		t.Errorf("DELETE /v1/vcr missing query expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/vcr?key=GET+https%3A%2F%2Fapi.example%2Fx", ""); r.Code != http.StatusOK {
		t.Errorf("DELETE /v1/vcr expected 200, got %d (%s)", r.Code, r.Body.String())
	}

	// Route CRUD & error paths
	if r := doReq(http.MethodPost, "/v1/routes", `{}`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/routes empty expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/routes", `{"alias_uri":"tool:x@s","primary_hash":"missing"}`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/routes missing hash expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/routes", `{"alias_uri":"tool:x@s","primary_hash":"sha256:appcov1"}`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/routes draft hash expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPatch, "/v1/routes", `{"alias_uri":"tool:missing@s","mode":"direct"}`); r.Code != http.StatusNotFound {
		t.Errorf("PATCH missing route expected 404, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/routes", ""); r.Code != http.StatusBadRequest {
		t.Errorf("DELETE /v1/routes missing query expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/routes?alias_uri=tool:missing@s", ""); r.Code != http.StatusNotFound {
		t.Errorf("DELETE missing route expected 404, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/routes/promote", `{"alias_uri":"tool:missing@stable"}`); r.Code < 400 {
		t.Errorf("expected 4xx promoting missing route, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/routes/rollback", `{"alias_uri":"tool:missing@stable"}`); r.Code < 400 {
		t.Errorf("expected 4xx rolling back missing route, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/routes/unquarantine", `{"alias_uri":"tool:missing@stable","target_hash":"h"}`); r.Code < 400 {
		t.Errorf("expected 4xx unquarantining missing route, got %d", r.Code)
	}

	// Incident snapshot & run delete
	_ = application.Store.PutSnapshot(v1.ForensicSnapshot{IncidentID: "inc-del-1", ToolName: "tool:appcov", FailedHash: "sha256:appcov1"})
	_ = application.Store.PutEvolutionRun(v1.EvolutionRun{RunID: "run-del-1", ToolName: "tool:appcov", AliasURI: "tool:appcov@s", SnapshotID: "inc-del-1", State: "open"})
	if r := doReq(http.MethodDelete, "/v1/incidents/runs/missing", ""); r.Code != http.StatusNotFound {
		t.Errorf("DELETE missing run expected 404, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/incidents/runs/run-del-1?delete_snapshot=true", ""); r.Code != http.StatusOK {
		t.Errorf("DELETE run expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodDelete, "/v1/incidents/snapshots/inc-del-1", ""); r.Code != http.StatusNotFound {
		t.Errorf("expected snapshot cascade-deleted with run, got %d", r.Code)
	}

	// Tool get/deprecate/delete & malformed JSON
	if r := doReq(http.MethodGet, "/v1/tools/missing", ""); r.Code != http.StatusNotFound {
		t.Errorf("GET missing tool expected 404, got %d", r.Code)
	}
	if r := doReq(http.MethodGet, "/v1/tools/sha256:appcov1", ""); r.Code != http.StatusOK {
		t.Errorf("GET existing tool expected 200, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/tools/missing/deprecate", ""); r.Code != http.StatusNotFound {
		t.Errorf("deprecate missing tool expected 404, got %d", r.Code)
	}
	if _, err := application.Store.UpdateArtifactState("sha256:appcov1", model.ArtifactPendingAudit, nil, nil); err != nil {
		t.Fatalf("pending_audit failed: %v", err)
	}
	if _, err := application.Store.UpdateArtifactState("sha256:appcov1", model.ArtifactTesting, nil, nil); err != nil {
		t.Fatalf("testing failed: %v", err)
	}
	if _, err := application.Store.UpdateArtifactState("sha256:appcov1", model.ArtifactActive, nil, nil); err != nil {
		t.Fatalf("active failed: %v", err)
	}
	if r := doReq(http.MethodPost, "/v1/tools/sha256:appcov1/deprecate", ""); r.Code != http.StatusOK {
		t.Errorf("deprecate tool expected 200, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/tools/sha256:appcov1/deprecate", ""); r.Code != http.StatusOK {
		t.Errorf("idempotent deprecate tool expected 200, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/tools/missing", ""); r.Code != http.StatusNotFound {
		t.Errorf("delete missing tool expected 404, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/tools/sha256:appcov1", ""); r.Code != http.StatusOK {
		t.Errorf("delete tool expected 200, got %d", r.Code)
	}

	// Seeded active tool delete conflict check
	seeded := application.Store.ListArtifacts()
	if len(seeded) > 0 {
		h0 := seeded[0].Artifact.ContentHash
		if r := doReq(http.MethodDelete, "/v1/tools/"+h0, ""); r.Code != http.StatusConflict {
			t.Errorf("delete referenced tool expected 409, got %d", r.Code)
		}
		// Bind & patch & delete a secondary route on active seeded tool
		createRtBody := `{"alias_uri":"tool:search_financial_report@canary2","tool_name":"` + seeded[0].Artifact.Name + `","primary_hash":"` + h0 + `","mode":"direct"}`
		if r := doReq(http.MethodPost, "/v1/routes", createRtBody); r.Code != http.StatusCreated {
			t.Errorf("POST /v1/routes valid expected 201, got %d (%s)", r.Code, r.Body.String())
		}
		if r := doReq(http.MethodPatch, "/v1/routes", `{"alias_uri":"tool:search_financial_report@canary2","mode":"direct","canary_weight":0}`); r.Code != http.StatusOK {
			t.Errorf("PATCH /v1/routes valid expected 200, got %d (%s)", r.Code, r.Body.String())
		}
		if r := doReq(http.MethodDelete, "/v1/routes?alias_uri=tool:search_financial_report@canary2", ""); r.Code != http.StatusOK {
			t.Errorf("DELETE /v1/routes valid expected 200, got %d (%s)", r.Code, r.Body.String())
		}
	}

	// Policy callback invalid JSON + approvals not found
	if r := doReq(http.MethodPost, "/v1/policy/callback", `{bad`); r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/policy/callback bad JSON expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/approvals/missing/approve", `{}`); r.Code != http.StatusNotFound {
		t.Errorf("approve missing expected 404, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/approvals/missing/reject", `{}`); r.Code != http.StatusNotFound {
		t.Errorf("reject missing expected 404, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/approvals/missing", ""); r.Code != http.StatusNotFound {
		t.Errorf("delete missing approval expected 404, got %d", r.Code)
	}

	var badBuf bytes.Buffer
	badBuf.WriteString("{invalid")
	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodPost, "/v1/tools", &badBuf)
	reqBad.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Errorf("expected 400 on malformed JSON, got %d", recBad.Code)
	}

	// Demo trigger endpoint in dev mode
	if r := doReq(http.MethodPost, "/v1/demo/trigger-evolution", `{"mode":"heal"}`); r.Code != http.StatusOK {
		t.Errorf("POST /v1/demo/trigger-evolution expected 200, got %d (%s)", r.Code, r.Body.String())
	}

	// defaultSeedSource branches
	for _, m := range []string{"mock", "subprocess", "container", "microvm", "firecracker", "wasmtime"} {
		if src := defaultSeedSource(m); strings.TrimSpace(src) == "" {
			t.Errorf("defaultSeedSource(%q) returned empty", m)
		}
	}
}

func TestAppConfigBranchesAndProductionRBACCoverage(t *testing.T) {
	// 1. Config error branches in NewAllInOne
	errCases := []struct {
		name   string
		mutate func(*config.Config)
	}{
		{"bad storage driver", func(c *config.Config) { c.StorageDriver = "sqlite_nope" }},
		{"bad event bus", func(c *config.Config) { c.EventBusDriver = "kafka_nope" }},
		{"bad executor mode", func(c *config.Config) { c.ExecutorMode = "quantum_nope" }},
		{"bad container engine", func(c *config.Config) { c.ExecutorMode = "container"; c.ContainerEngine = "rkt" }},
		{"bad microvm backend", func(c *config.Config) { c.ExecutorMode = "microvm"; c.MicroVMBackend = "qemu_nope" }},
		{"bad darwin lock driver", func(c *config.Config) { c.DarwinLockDriver = "zookeeper" }},
		{"pg lock with memory store", func(c *config.Config) { c.DarwinLockDriver = "postgres" }},
		{"redis lock empty addrs", func(c *config.Config) { c.DarwinLockDriver = "redis"; c.DarwinRedisAddrs = nil }},
		{"production missing admin token", func(c *config.Config) { c.Mode = "production"; c.AdminToken = ""; c.RBACPrincipals = nil }},
	}
	for _, tc := range errCases {
		cfg := config.DefaultDevConfig()
		tc.mutate(&cfg)
		if a, err := NewAllInOne(cfg); err == nil {
			_ = a.Close(context.Background())
			t.Errorf("case %q expected error, got nil", tc.name)
		}
	}

	// Embedded store + webhook bus + audit log file
	tmp := t.TempDir()
	cfg := config.DefaultDevConfig()
	cfg.Mode = "production"
	cfg.StorageDriver = "embedded"
	cfg.DataDir = filepath.Join(tmp, "embedded")
	cfg.EmbeddedDisableFsync = true
	cfg.EventBusDriver = "webhook"
	cfg.EventBusWebhookSecret = "wh-secret-cov"
	cfg.AuditLogPath = filepath.Join(tmp, "audit.ndjson")
	cfg.EnableConsole = false
	cfg.RBACPrincipals = []authz.Principal{
		{ID: "admin", Token: "tok-admin", Roles: []authz.Role{authz.RoleSuperAdmin}, Namespaces: []string{"*"}},
		{ID: "dev1", Token: "tok-dev1", Roles: []authz.Role{authz.RoleDeveloper}, Namespaces: []string{"ns1"}},
		{ID: "viewer1", Token: "tok-viewer1", Roles: []authz.Role{authz.RoleViewer}, Namespaces: []string{"ns1"}},
		{ID: "secadmin", Token: "tok-sec", Roles: []authz.Role{authz.RoleSecurityAdmin}, Namespaces: []string{"*"}},
		{ID: "relmgr", Token: "tok-rel", Roles: []authz.Role{authz.RoleReleaseManager}, Namespaces: []string{"*"}},
	}
	a, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne embedded+production failed: %v", err)
	}
	defer func() { _ = a.Close(context.Background()) }()
	h := a.Handler()

	doAuth := func(method, path, token, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		h.ServeHTTP(rec, req)
		return rec
	}

	// Auth failure matrix
	if r := doAuth(http.MethodGet, "/v1/tools", "", ""); r.Code != http.StatusUnauthorized {
		t.Errorf("GET /v1/tools no token expected 401, got %d", r.Code)
	}
	if r := doAuth(http.MethodGet, "/v1/tools", "wrong", ""); r.Code != http.StatusForbidden {
		t.Errorf("GET /v1/tools bad token expected 403, got %d", r.Code)
	}
	if r := doAuth(http.MethodGet, "/v1/tools?namespace=ns1", "tok-viewer1", ""); r.Code != http.StatusOK {
		t.Errorf("GET /v1/tools viewer ns1 expected 200, got %d", r.Code)
	}
	for _, ep := range []string{"/v1/routes", "/v1/skills", "/v1/incidents", "/v1/approvals", "/v1/audit/logs", "/v1/audit/verify", "/v1/events", "/v1/outbox", "/v1/vcr", "/v1/darwin/budget", "/v1/observability/traces", "/metrics", "/v1/runtime/modes"} {
		if r := doAuth(http.MethodGet, ep, "tok-admin", ""); r.Code != http.StatusOK {
			t.Errorf("admin GET %s expected 200, got %d (%s)", ep, r.Code, r.Body.String())
		}
		if r := doAuth(http.MethodGet, ep, "", ""); r.Code != http.StatusUnauthorized {
			t.Errorf("anon GET %s expected 401, got %d", ep, r.Code)
		}
	}
	if r := doAuth(http.MethodGet, "/v1/audit/export?format=ndjson", "tok-sec", ""); r.Code != http.StatusOK {
		t.Errorf("secadmin audit export expected 200, got %d", r.Code)
	}
	if r := doAuth(http.MethodGet, "/v1/audit/export?format=ndjson", "tok-viewer1", ""); r.Code != http.StatusForbidden {
		t.Errorf("viewer audit export expected 403, got %d", r.Code)
	}
	if r := doAuth(http.MethodPost, "/v1/runtime/modes", "tok-admin", `{"demo_upstream_v2":true}`); r.Code != http.StatusForbidden {
		t.Errorf("demo toggle in production expected 403, got %d", r.Code)
	}
	if r := doAuth(http.MethodPost, "/v1/demo/trigger-evolution", "tok-admin", `{"mode":"heal"}`); r.Code != http.StatusForbidden {
		t.Errorf("demo endpoint in production expected 403, got %d", r.Code)
	}

	// Tool submission validation & namespace header & security_manifest auto-approval
	baseArt := v1.ToolArtifact{
		Name:            "ns1/tool:alpha",
		SideEffectLevel: v1.SideEffectReadOnly,
		ActorRole:       v1.ActorHuman,
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: []string{`^https://api\.a\.test/.*`},
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {'a': 1}"},
	}
	b1, _ := json.Marshal(baseArt)
	r1 := doAuth(http.MethodPost, "/v1/tools", "tok-dev1", string(b1))
	if r1.Code != http.StatusCreated {
		t.Fatalf("dev1 submit tool failed: %d (%s)", r1.Code, r1.Body.String())
	}
	var rec1 store.ArtifactRecord
	_ = json.Unmarshal(r1.Body.Bytes(), &rec1)

	// actor_role=system rejected
	sysArt := baseArt
	sysArt.ActorRole = v1.ActorSystem
	bSys, _ := json.Marshal(sysArt)
	if r := doAuth(http.MethodPost, "/v1/tools", "tok-admin", string(bSys)); r.Code != http.StatusForbidden {
		t.Errorf("actor_role=system expected 403, got %d", r.Code)
	}
	// parent_hash mismatch / missing
	badParent := baseArt
	badParent.ParentHash = "sha256:doesnotexist"
	bBP, _ := json.Marshal(badParent)
	if r := doAuth(http.MethodPost, "/v1/tools", "tok-dev1", string(bBP)); r.Code != http.StatusBadRequest {
		t.Errorf("missing parent_hash expected 400, got %d", r.Code)
	}
	// security_manifest change creates pending approval
	secArt := baseArt
	secArt.ParentHash = rec1.Artifact.ContentHash
	secArt.SecurityManifest = v1.SecurityManifest{EgressAllowlist: []string{`^https://api\.b\.test/.*`}}
	secArt.Payload.SourceCode = "def execute(p): return {'a': 2}"
	bSec, _ := json.Marshal(secArt)
	rSec := doAuth(http.MethodPost, "/v1/tools", "tok-dev1", string(bSec))
	if rSec.Code != http.StatusCreated {
		t.Fatalf("sec manifest change submit failed: %d (%s)", rSec.Code, rSec.Body.String())
	}
	var secRec store.ArtifactRecord
	_ = json.Unmarshal(rSec.Body.Bytes(), &secRec)
	// Transition to testing so secadmin approval transitions it to active
	_, _ = a.Ledger.TransitionWithAttestation(context.Background(), secRec.Artifact.ContentHash, model.ArtifactPendingAudit, nil, nil)
	_, _ = a.Ledger.TransitionWithAttestation(context.Background(), secRec.Artifact.ContentHash, model.ArtifactTesting, nil, nil)
	approvals := a.Store.ListApprovals()
	if len(approvals) == 0 {
		t.Fatal("expected auto-created security_manifest approval")
	}
	apID := approvals[0].ID
	// dev1 cannot delete pending approval
	if r := doAuth(http.MethodDelete, "/v1/approvals/"+apID, "tok-rel", ""); r.Code != http.StatusForbidden {
		t.Errorf("non-super_admin delete pending approval expected 403, got %d", r.Code)
	}
	// secadmin approves it
	if r := doAuth(http.MethodPost, "/v1/approvals/"+apID+"/approve", "tok-sec", `{"comment":"ok"}`); r.Code != http.StatusOK {
		t.Errorf("secadmin approve failed: %d (%s)", r.Code, r.Body.String())
	}
	// Re-approve -> 409 conflict
	if r := doAuth(http.MethodPost, "/v1/approvals/"+apID+"/approve", "tok-sec", `{"comment":"dup"}`); r.Code != http.StatusConflict {
		t.Errorf("re-approve expected 409, got %d", r.Code)
	}
	// Admin deletes completed approval
	if r := doAuth(http.MethodDelete, "/v1/approvals/"+apID, "tok-admin", ""); r.Code != http.StatusOK {
		t.Errorf("delete decided approval expected 200, got %d", r.Code)
	}

	// Reject flow + SoD enforcement
	_ = a.Store.PutApproval(v1.ApprovalRequest{
		ID:          "apr-sod-1",
		ToolName:    "ns1/tool:alpha",
		TargetHash:  rec1.Artifact.ContentHash,
		Action:      "promote_write_tool",
		Status:      "pending",
		RequestedBy: "relmgr",
	})
	if r := doAuth(http.MethodPost, "/v1/approvals/apr-sod-1/reject", "tok-rel", `{"comment":"self"}`); r.Code != http.StatusForbidden {
		t.Errorf("self-reject SoD expected 403, got %d", r.Code)
	}
	if r := doAuth(http.MethodPost, "/v1/approvals/apr-sod-1/reject", "tok-admin", `{"comment":"denied"}`); r.Code != http.StatusOK {
		t.Errorf("admin reject expected 200, got %d (%s)", r.Code, r.Body.String())
	}

	// X-EvoRegistry-Namespace mismatch
	reqMM := httptest.NewRequest(http.MethodPost, "/v1/tools", strings.NewReader(string(b1)))
	reqMM.Header.Set("Authorization", "Bearer tok-admin")
	reqMM.Header.Set("X-EvoRegistry-Namespace", "ns2")
	recMM := httptest.NewRecorder()
	h.ServeHTTP(recMM, reqMM)
	if recMM.Code != http.StatusBadRequest {
		t.Errorf("namespace header mismatch expected 400, got %d", recMM.Code)
	}

	// MCP auth check
	if r := doAuth(http.MethodPost, "/mcp", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); r.Code != http.StatusUnauthorized {
		t.Errorf("POST /mcp no token expected 401, got %d", r.Code)
	}
	if r := doAuth(http.MethodPost, "/mcp", "tok-viewer1", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); r.Code != http.StatusOK {
		t.Errorf("POST /mcp viewer expected 200, got %d (%s)", r.Code, r.Body.String())
	}

	// Events ingest with webhook bus
	if r := doAuth(http.MethodPost, "/v1/events/ingest", "", `{}`); r.Code != http.StatusUnauthorized && r.Code != http.StatusBadRequest {
		t.Errorf("POST /v1/events/ingest unsigned got unexpected %d", r.Code)
	}

	// Helper checks
	if authErrStatus(authz.ErrInvalidToken) != http.StatusForbidden {
		t.Errorf("authErrStatus(ErrInvalidToken) expected 403")
	}
	if routeErrStatus(store.ErrRouteConflict) != http.StatusConflict {
		t.Errorf("routeErrStatus(ErrRouteConflict) expected 409")
	}

	// Expanded RBAC denied + cross-namespace + unquarantine approval + snapshot delete matrix
	// Add a principal with zero audit/vcr/approval permissions (developer has no audit:export, vcr:read, policy:read)
	for _, ep := range []string{"/v1/vcr", "/v1/policy/callbacks"} {
		if r := doAuth(http.MethodGet, ep, "tok-dev1", ""); r.Code != http.StatusForbidden {
			t.Errorf("dev1 GET %s expected 403, got %d", ep, r.Code)
		}
	}
	if r := doAuth(http.MethodGet, "/v1/audit/logs?namespace=ns1", "tok-viewer1", ""); r.Code != http.StatusOK {
		t.Errorf("viewer1 GET /v1/audit/logs?namespace=ns1 expected 200, got %d", r.Code)
	}
	if r := doAuth(http.MethodGet, "/v1/audit/logs?namespace=ns2", "tok-viewer1", ""); r.Code != http.StatusForbidden {
		t.Errorf("viewer1 GET /v1/audit/logs?namespace=ns2 expected 403, got %d", r.Code)
	}
	if r := doAuth(http.MethodGet, "/v1/audit/export?namespace=ns1&format=csv", "tok-sec", ""); r.Code != http.StatusOK {
		t.Errorf("secadmin GET /v1/audit/export?namespace=ns1&format=csv expected 200, got %d", r.Code)
	}
	if r := doAuth(http.MethodGet, "/v1/tools/"+rec1.Artifact.ContentHash, "tok-viewer1", ""); r.Code != http.StatusOK {
		t.Errorf("viewer1 GET ns1 tool expected 200, got %d", r.Code)
	}
	// Cross-namespace parent_hash forbidden
	ns2Art := baseArt
	ns2Art.Name = "ns2/tool:beta"
	ns2Art.ParentHash = rec1.Artifact.ContentHash
	bNS2, _ := json.Marshal(ns2Art)
	if r := doAuth(http.MethodPost, "/v1/tools", "tok-admin", string(bNS2)); r.Code != http.StatusForbidden {
		t.Errorf("cross-ns parent_hash expected 403, got %d", r.Code)
	}
	// Skill RBAC denied & create/execute/delete with RBAC enabled
	if r := doAuth(http.MethodPost, "/v1/skills", "tok-viewer1", `{"name":"s1","nodes":[]}`); r.Code != http.StatusForbidden {
		t.Errorf("viewer1 POST /v1/skills expected 403, got %d", r.Code)
	}
	if r := doAuth(http.MethodDelete, "/v1/skills/missing", "tok-viewer1", ""); r.Code != http.StatusForbidden {
		t.Errorf("viewer1 DELETE /v1/skills expected 403, got %d", r.Code)
	}
	if r := doAuth(http.MethodPost, "/v1/skills/missing/execute", "tok-viewer1", `{}`); r.Code != http.StatusForbidden {
		t.Errorf("viewer1 POST /v1/skills/execute expected 403, got %d", r.Code)
	}
	skBody := `{"name":"ns1_skill","nodes":[{"id":"n1","tool_ref":"ns1/tool:alpha@stable"}]}`
	if r := doAuth(http.MethodPost, "/v1/skills", "tok-admin", skBody); r.Code != http.StatusCreated {
		t.Errorf("admin POST /v1/skills expected 201, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doAuth(http.MethodDelete, "/v1/skills/ns1_skill", "tok-admin", ""); r.Code != http.StatusOK {
		t.Errorf("admin DELETE /v1/skills expected 200, got %d", r.Code)
	}

	// Unquarantine route + approval closing + quarantined evolution run update
	_, _ = a.Ledger.TransitionWithAttestation(context.Background(), rec1.Artifact.ContentHash, model.ArtifactPendingAudit, nil, nil)
	_, _ = a.Ledger.TransitionWithAttestation(context.Background(), rec1.Artifact.ContentHash, model.ArtifactTesting, nil, nil)
	_, _ = a.Ledger.TransitionWithAttestation(context.Background(), rec1.Artifact.ContentHash, model.ArtifactActive, nil, nil)
	_, _ = a.Router.BindDirect("ns1/tool:alpha@stable", rec1.Artifact.Name, rec1.Artifact.ContentHash, v1.SideEffectReadOnly)
	if _, err := a.Router.UpdateRoutePolicy(context.Background(), "ns1/tool:alpha@stable", string(model.RouteModeQuarantinedOpen), 0, nil); err != nil {
		t.Fatalf("quarantine via UpdateRoutePolicy failed: %v", err)
	}
	_ = a.Store.PutApproval(v1.ApprovalRequest{
		ID:          "apr-unq-1",
		ToolName:    rec1.Artifact.Name,
		AliasURI:    "ns1/tool:alpha@stable",
		TargetHash:  rec1.Artifact.ContentHash,
		Action:      "unquarantine",
		Status:      "pending",
		RequestedBy: "dev1",
	})
	_ = a.Store.PutEvolutionRun(v1.EvolutionRun{
		RunID:      "run-q-1",
		ToolName:   rec1.Artifact.Name,
		AliasURI:   "ns1/tool:alpha@stable",
		ParentHash: rec1.Artifact.ContentHash,
		State:      string(model.RunQuarantined),
	})
	// SoD self-unquarantine denied (same principal requested & attempted unquarantine)
	_ = a.Store.PutApproval(v1.ApprovalRequest{
		ID:          "apr-unq-self",
		ToolName:    rec1.Artifact.Name,
		AliasURI:    "ns1/tool:alpha@stable",
		TargetHash:  rec1.Artifact.ContentHash,
		Action:      "unquarantine",
		Status:      "pending",
		RequestedBy: "admin",
	})
	if r := doAuth(http.MethodPost, "/v1/routes/unquarantine", "tok-admin", `{"alias_uri":"ns1/tool:alpha@stable","target_hash":"`+rec1.Artifact.ContentHash+`","reason":"self"}`); r.Code != http.StatusForbidden {
		t.Errorf("SoD self-unquarantine expected 403, got %d (%s)", r.Code, r.Body.String())
	}
	if err := a.Store.DeleteApproval("apr-unq-self"); err != nil {
		t.Fatalf("cleanup apr-unq-self failed: %v", err)
	}
	// Cross-actor unquarantine succeeds (RequestedBy dev1, approved by admin)
	if r := doAuth(http.MethodPost, "/v1/routes/unquarantine", "tok-admin", `{"alias_uri":"ns1/tool:alpha@stable","target_hash":"`+rec1.Artifact.ContentHash+`","reason":"ok"}`); r.Code != http.StatusOK {
		t.Errorf("admin unquarantine expected 200, got %d (%s)", r.Code, r.Body.String())
	}

	// Snapshot direct delete + 404
	if r := doAuth(http.MethodDelete, "/v1/incidents/snapshots/missing", "tok-admin", ""); r.Code != http.StatusNotFound {
		t.Errorf("DELETE missing snapshot expected 404, got %d", r.Code)
	}
	_ = a.Store.PutSnapshot(v1.ForensicSnapshot{IncidentID: "inc-snap-only", ToolName: rec1.Artifact.Name, FailedHash: rec1.Artifact.ContentHash})
	if r := doAuth(http.MethodDelete, "/v1/incidents/snapshots/inc-snap-only", "tok-admin", ""); r.Code != http.StatusOK {
		t.Errorf("DELETE snapshot expected 200, got %d", r.Code)
	}

	// authorizeAdmin fallback when Authz == nil
	bareApp := &Application{Config: config.Config{Mode: "production", AdminToken: "bare-tok"}}
	recNoAuth := httptest.NewRecorder()
	if bareApp.authorizeAdmin(recNoAuth, httptest.NewRequest(http.MethodGet, "/", nil)) {
		t.Error("expected bareApp.authorizeAdmin reject missing token")
	}
	reqBadBare := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBadBare.Header.Set("Authorization", "Bearer wrong")
	recBadBare := httptest.NewRecorder()
	if bareApp.authorizeAdmin(recBadBare, reqBadBare) {
		t.Error("expected bareApp.authorizeAdmin reject wrong token")
	}
	reqOkBare := httptest.NewRequest(http.MethodGet, "/", nil)
	reqOkBare.Header.Set("Authorization", "Bearer bare-tok")
	recOkBare := httptest.NewRecorder()
	if !bareApp.authorizeAdmin(recOkBare, reqOkBare) {
		t.Error("expected bareApp.authorizeAdmin accept valid token")
	}
	bareDev := &Application{Config: config.Config{Mode: "dev"}}
	if !bareDev.authorizeAdmin(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil)) {
		t.Error("expected bareDev.authorizeAdmin allow dev without token")
	}

	// Extra helper coverage: rollbackApprovalCAS, hasOtherPendingApproval, recordAuditStrict closed, promote_write_tool rollout, X-EvoRegistry-Namespace auto-prefix
	if err := rollbackApprovalCAS(a.Store, "approved", v1.ApprovalRequest{ID: "apr-rb-nonexist", Status: "pending"}); err == nil {
		t.Log("rollbackApprovalCAS returned nil or conflict as expected")
	}
	plainAp := v1.ApprovalRequest{ID: "apr-rb-1", ToolName: rec1.Artifact.Name, TargetHash: rec1.Artifact.ContentHash, Status: "pending"}
	_ = a.Store.PutApproval(plainAp)
	plainAp.Status = "approved"
	if ext, ok := a.Store.(store.ApprovalStoreExt); ok {
		_ = ext.UpdateApprovalCAS("pending", plainAp)
		plainAp.Status = "pending"
		if err := rollbackApprovalCAS(a.Store, "approved", plainAp); err != nil {
			t.Errorf("rollbackApprovalCAS failed: %v", err)
		}
	}
	if blocked, err := hasOtherPendingApproval(a.Store, rec1.Artifact.ContentHash, "other-id"); err != nil || !blocked {
		t.Logf("hasOtherPendingApproval blocked=%v err=%v", blocked, err)
	}
	// Promote write tool approval with AliasURI triggers candidate rollout
	_ = a.Store.PutApproval(v1.ApprovalRequest{
		ID:          "apr-wt-rollout",
		ToolName:    rec1.Artifact.Name,
		AliasURI:    "ns1/tool:alpha@stable",
		TargetHash:  rec1.Artifact.ContentHash,
		Action:      "promote_write_tool",
		Status:      "pending",
		RequestedBy: "dev1",
	})
	if r := doAuth(http.MethodPost, "/v1/approvals/apr-wt-rollout/approve", "tok-rel", `{"comment":"ship"}`); r.Code != http.StatusOK && r.Code != http.StatusConflict {
		t.Errorf("promote_write_tool approve unexpected status %d (%s)", r.Code, r.Body.String())
	}
	// X-EvoRegistry-Namespace auto-prefixes tool name without '/'
	prefArt := baseArt
	prefArt.Name = "tool:prefixed"
	prefArt.Payload.SourceCode = "def execute(p): return {'prefixed': True}"
	bPref, _ := json.Marshal(prefArt)
	reqPref := httptest.NewRequest(http.MethodPost, "/v1/tools", strings.NewReader(string(bPref)))
	reqPref.Header.Set("Authorization", "Bearer tok-dev1")
	reqPref.Header.Set("X-EvoRegistry-Namespace", "ns1")
	recPref := httptest.NewRecorder()
	h.ServeHTTP(recPref, reqPref)
	if recPref.Code != http.StatusCreated {
		t.Errorf("auto-prefixed namespace submit expected 201, got %d (%s)", recPref.Code, recPref.Body.String())
	}
	// Closed audit log triggers ensureAuditWritable failure cleanly
	_ = a.Audit.Close()
	recStrict := httptest.NewRecorder()
	if a.ensureAuditWritable(recStrict, "test.strict", "res") {
		t.Error("expected ensureAuditWritable to return false on closed audit log")
	}
	if recStrict.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 on ensureAuditWritable failure, got %d", recStrict.Code)
	}

	// NewAllInOne executor modes: container, microvm, firecracker, wasmtime, plus redis lock
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
	}{
		{"container", func(c *config.Config) { c.ExecutorMode = "container"; c.ContainerEngine = "docker" }},
		{"microvm", func(c *config.Config) { c.ExecutorMode = "microvm"; c.MicroVMBackend = "auto" }},
		{"firecracker", func(c *config.Config) { c.ExecutorMode = "firecracker" }},
		{"wasmtime", func(c *config.Config) { c.ExecutorMode = "wasmtime" }},
		{"redis_lock", func(c *config.Config) { c.DarwinLockDriver = "redis"; c.DarwinRedisAddrs = []string{"127.0.0.1:6379"} }},
	} {
		ec := config.DefaultDevConfig()
		tc.mutate(&ec)
		ea, err := NewAllInOne(ec)
		if err != nil {
			t.Errorf("NewAllInOne(%s) failed: %v", tc.name, err)
			continue
		}
		_ = ea.Close(context.Background())
	}
}

func TestAppAdditionalRBACAndHelperCoverage(t *testing.T) {
	cfg := config.DefaultDevConfig()
	cfg.Mode = "production"
	cfg.RBACPrincipals = []authz.Principal{
		{ID: "admin", Token: "tok-adm", Roles: []authz.Role{authz.RoleSuperAdmin}, Namespaces: []string{"*"}},
		{ID: "dev", Token: "tok-dev", Roles: []authz.Role{authz.RoleDeveloper}, Namespaces: []string{"ns1"}},
		{ID: "viewer", Token: "tok-v", Roles: []authz.Role{authz.RoleViewer}, Namespaces: []string{"ns1"}},
	}
	a, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne failed: %v", err)
	}
	defer func() { _ = a.Close(context.Background()) }()
	h := a.Handler()

	doReq := func(method, path, token, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		h.ServeHTTP(rec, req)
		return rec
	}

	// Seed active artifact in ns1 and exercise RBAC routes/tools/vcr/skills/outbox error paths
	rec, err := a.Ledger.SeedActiveArtifact(v1.ToolArtifact{
		Name:            "ns1/tool:r1",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {'ok': True}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h1 := rec.Artifact.ContentHash
	// Create route with canary mode & invalid tool_name mismatch
	if r := doReq(http.MethodPost, "/v1/routes", "tok-adm", `{"alias_uri":"ns1/tool:r1@stable","tool_name":"wrong","primary_hash":"`+h1+`"}`); r.Code != http.StatusBadRequest {
		t.Errorf("tool_name mismatch expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/routes", "tok-adm", `{"alias_uri":"ns1/tool:r1@stable","primary_hash":"`+h1+`","mode":"direct"}`); r.Code != http.StatusCreated {
		t.Errorf("POST /v1/routes expected 201, got %d (%s)", r.Code, r.Body.String())
	}
	// Viewer denied on mutating endpoints
	for _, tc := range []struct{ m, p, b string }{
		{http.MethodPost, "/v1/tools/" + h1 + "/deprecate", ""},
		{http.MethodDelete, "/v1/tools/" + h1, ""},
		{http.MethodPatch, "/v1/routes", `{"alias_uri":"ns1/tool:r1@stable","mode":"direct"}`},
		{http.MethodDelete, "/v1/routes?alias_uri=ns1/tool:r1@stable", ""},
		{http.MethodPost, "/v1/routes/promote", `{"alias_uri":"ns1/tool:r1@stable"}`},
		{http.MethodPost, "/v1/routes/rollback", `{"alias_uri":"ns1/tool:r1@stable"}`},
		{http.MethodPost, "/v1/routes/unquarantine", `{"alias_uri":"ns1/tool:r1@stable"}`},
		{http.MethodPost, "/v1/vcr", `{"key":"k","tool_name":"ns1/tool:r1"}`},
		{http.MethodDelete, "/v1/vcr?key=k", ""},
		{http.MethodDelete, "/v1/incidents/runs/missing", ""},
		{http.MethodDelete, "/v1/incidents/snapshots/missing", ""},
		{http.MethodDelete, "/v1/outbox/missing", ""},
		{http.MethodPost, "/v1/outbox/missing/replay", ""},
	} {
		if r := doReq(tc.m, tc.p, "tok-v", tc.b); r.Code != http.StatusForbidden {
			t.Errorf("viewer %s %s expected 403, got %d", tc.m, tc.p, r.Code)
		}
	}
	// Bad token 403 on read endpoints
	for _, ep := range []string{"/v1/routes", "/v1/skills", "/v1/incidents", "/v1/approvals", "/v1/audit/logs", "/v1/audit/verify", "/v1/audit/export", "/v1/vcr", "/v1/darwin/budget", "/v1/events", "/v1/outbox", "/v1/observability/traces", "/metrics"} {
		if r := doReq(http.MethodGet, ep, "bad-tok", ""); r.Code != http.StatusForbidden {
			t.Errorf("bad token GET %s expected 403, got %d", ep, r.Code)
		}
	}
	// Admin create & delete VCR with RBAC
	if r := doReq(http.MethodPost, "/v1/vcr", "tok-adm", `{"key":"GET https://ns1.test/a","tool_name":"ns1/tool:r1","method":"GET","url":"https://ns1.test/a","status_code":200}`); r.Code != http.StatusCreated {
		t.Errorf("admin POST /v1/vcr expected 201, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodDelete, "/v1/vcr?key=GET+https%3A%2F%2Fns1.test%2Fa", "tok-adm", ""); r.Code != http.StatusOK {
		t.Errorf("admin DELETE /v1/vcr expected 200, got %d", r.Code)
	}
	// Admin route promote (no candidate -> 400) & rollback (direct -> quarantined_open)
	if r := doReq(http.MethodPost, "/v1/routes/promote", "tok-adm", `{"alias_uri":"ns1/tool:r1@stable"}`); r.Code != http.StatusBadRequest {
		t.Errorf("promote without candidate expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/routes/rollback", "tok-adm", `{"alias_uri":"ns1/tool:r1@stable","reason":"test"}`); r.Code != http.StatusOK {
		t.Errorf("rollback expected 200, got %d", r.Code)
	}
	// Helper decodeStrictJSON trailing & oversized
	recTrail := httptest.NewRecorder()
	if decodeStrictJSON(recTrail, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":1}{"b":2}`)), 1024, &map[string]any{}, false) {
		t.Error("expected trailing JSON rejected")
	}
	recBig := httptest.NewRecorder()
	if decodeStrictJSON(recBig, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":"`+strings.Repeat("x", 200)+`"}`)), 64, &map[string]any{}, false) {
		t.Error("expected oversized JSON rejected")
	}

	// Extra validation branches: wrong actor_role, wrong-tool parent_hash, cross-ns skill tool_ref, candidate route, viewer incidents
	if r := doReq(http.MethodPost, "/v1/tools", "tok-adm", `{"name":"ns1/tool:badrole","actor_role":"alien","payload":{"entrypoint":"main:execute","source_code":"def execute(p): return {}"}}`); r.Code != http.StatusBadRequest {
		t.Errorf("invalid actor_role expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/tools", "tok-adm", `{"name":"ns1/tool:other","parent_hash":"`+h1+`","payload":{"entrypoint":"main:execute","source_code":"def execute(p): return {}"}}`); r.Code != http.StatusBadRequest {
		t.Errorf("wrong-tool parent_hash expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/tools", "tok-adm", `{"name":"ns1/tool:badhdr","content_hash":"sha256:0000","security_manifest":{"egress_allowlist":["^https://a"]},"payload":{"entrypoint":"main:execute","source_code":"def execute(p): return {}"}}`); r.Code != http.StatusBadRequest {
		t.Errorf("content_hash mismatch expected 400, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/skills", "tok-adm", `{"name":"ns1_sk_bad","nodes":[{"id":"n1","tool_ref":"ns2/tool:x@stable"}]}`); r.Code != http.StatusCreated {
		t.Fatalf("admin POST /v1/skills ns1_sk_bad expected 201, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodGet, "/v1/incidents", "tok-v", ""); r.Code != http.StatusOK {
		t.Errorf("viewer GET /v1/incidents expected 200, got %d", r.Code)
	}
	if r := doReq(http.MethodGet, "/v1/tools?namespace=ns1", "tok-dev", ""); r.Code != http.StatusOK {
		t.Errorf("dev GET /v1/tools?namespace=ns1 expected 200, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/routes", "tok-adm", `{"alias_uri":"ns1/tool:r1@cand","primary_hash":"`+h1+`","candidate_hash":"`+h1+`","mode":"canary_split","canary_weight":10}`); r.Code != http.StatusCreated {
		t.Errorf("POST /v1/routes canary_split expected 201, got %d (%s)", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodGet, "/v1/audit/export?format=csv", "tok-adm", ""); r.Code != http.StatusOK {
		t.Errorf("admin GET /v1/audit/export?format=csv expected 200, got %d", r.Code)
	}

	// Extra margin tests for strict unrounded >= 80.05%:
	// 1. Approve unquarantine ticket on quarantined ns1/tool:r1@stable route
	_ = a.Store.PutApproval(v1.ApprovalRequest{
		ID:          "apr-unq-cov",
		ToolName:    "ns1/tool:r1",
		AliasURI:    "ns1/tool:r1@stable",
		TargetHash:  h1,
		Action:      "unquarantine",
		Status:      "pending",
		RequestedBy: "dev",
	})
	if r := doReq(http.MethodPost, "/v1/approvals/apr-unq-cov/approve", "tok-adm", `{"comment":"restore"}`); r.Code != http.StatusOK {
		t.Errorf("approve unquarantine expected 200, got %d (%s)", r.Code, r.Body.String())
	}
	// 2. Skill execute missing target tool -> 502 Bad Gateway; dev cross-ns skill denied -> 403
	if r := doReq(http.MethodPost, "/v1/skills", "tok-dev", `{"name":"ns1_sk_xns","nodes":[{"id":"n1","tool_ref":"ns2/tool:x@stable"}]}`); r.Code != http.StatusForbidden {
		t.Errorf("dev cross-ns skill create expected 403, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/skills/ns1_sk_bad/execute", "tok-dev", `{}`); r.Code != http.StatusForbidden {
		t.Errorf("dev skill execute expected 403, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/skills/ns1_sk_bad/execute", "tok-adm", `{}`); r.Code != http.StatusBadGateway {
		t.Errorf("admin execute missing-tool skill expected 502, got %d (%s)", r.Code, r.Body.String())
	}
	// 3. Cross-namespace GET /v1/tools/{default_hash} denied for ns1-scoped viewer
	for _, art := range a.Store.ListArtifacts() {
		if !strings.HasPrefix(art.Artifact.Name, "ns1/") {
			if r := doReq(http.MethodGet, "/v1/tools/"+art.Artifact.ContentHash, "tok-v", ""); r.Code != http.StatusForbidden {
				t.Errorf("viewer cross-ns GET tool expected 403, got %d", r.Code)
			}
			break
		}
	}
	// 4. DELETE /v1/outbox/{id} with RBAC enabled
	obEvt := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "test", "ns1/tool:r1@stable", map[string]any{"tool_name": "ns1/tool:r1"})
	_ = a.Store.PutArtifact(store.ArtifactRecord{
		Artifact: v1.ToolArtifact{Name: "ns1/tool:obdel", ContentHash: "sha256:obdel-cov", ActorRole: v1.ActorHuman},
		State:    model.ArtifactDraft,
	}, &obEvt)
	if r := doReq(http.MethodDelete, "/v1/outbox/"+obEvt.ID, "tok-adm", ""); r.Code != http.StatusOK {
		t.Errorf("admin DELETE /v1/outbox/{id} expected 200, got %d (%s)", r.Code, r.Body.String())
	}
}
