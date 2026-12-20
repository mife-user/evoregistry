package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestMCPStreamableHTTPAndSSECoverage(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(32)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	exec := runtime.NewLocalRunner()
	srv := NewServer(st, rt, exec, nil)
	srv.SetNamespaceFilter(func(_ context.Context, toolName string) bool {
		return !strings.HasPrefix(toolName, "secret/")
	})
	defer func() { _ = srv.Close() }()

	// Seed an allowed and a hidden tool
	recOK, err := led.SeedActiveArtifact(v1.ToolArtifact{
		Name:            "tool:mcp_cov",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {'ok': True}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rt.BindDirect("tool:mcp_cov@stable", recOK.Artifact.Name, recOK.Artifact.ContentHash, v1.SideEffectReadOnly)
	recSec, _ := led.SeedActiveArtifact(v1.ToolArtifact{
		Name:            "secret/tool:hidden",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	})
	_, _ = rt.BindDirect("secret/tool:hidden@stable", recSec.Artifact.Name, recSec.Artifact.ContentHash, v1.SideEffectReadOnly)

	doMCP := func(method, target, body string, hdrs map[string]string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Origin / method / content-type / accept / session / JSON-RPC errors
	if r := doMCP(http.MethodPost, "/mcp", `{}`, map[string]string{"Origin": "https://evil.example.com", "Content-Type": "application/json"}); r.Code != http.StatusForbidden {
		t.Errorf("bad origin expected 403, got %d", r.Code)
	}
	if r := doMCP(http.MethodPut, "/mcp", `{}`, map[string]string{"Content-Type": "application/json"}); r.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT /mcp expected 405, got %d", r.Code)
	}
	if r := doMCP(http.MethodPost, "/mcp", `{}`, map[string]string{"Content-Type": "text/plain"}); r.Code != http.StatusUnsupportedMediaType {
		t.Errorf("wrong content-type expected 415, got %d", r.Code)
	}
	if r := doMCP(http.MethodPost, "/mcp", `{}`, map[string]string{"Content-Type": "application/json", mcpSessionHeader: "s1", "Accept": "application/json"}); r.Code != http.StatusNotFound {
		t.Errorf("missing session expected 404, got %d", r.Code)
	}
	if r := doMCP(http.MethodPost, "/mcp?sessionId=leg1", `{}`, map[string]string{"Content-Type": "application/json", mcpSessionHeader: "s1"}); r.Code != http.StatusBadRequest {
		t.Errorf("combined session headers expected 400, got %d", r.Code)
	}
	if r := doMCP(http.MethodPost, "/mcp", `{bad`, map[string]string{"Content-Type": "application/json", "Accept": "application/json"}); r.Code != http.StatusBadRequest {
		t.Errorf("bad JSON expected 400, got %d", r.Code)
	}
	if r := doMCP(http.MethodPost, "/mcp", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, map[string]string{"Content-Type": "application/json", "Accept": "application/json"}); r.Code != http.StatusBadRequest {
		t.Errorf("bad jsonrpc version expected 400, got %d", r.Code)
	}
	if r := doMCP(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, map[string]string{"Content-Type": "application/json"}); r.Code != http.StatusAccepted {
		t.Errorf("notification without id expected 202, got %d", r.Code)
	}
	if r := doMCP(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, map[string]string{"Content-Type": "application/json", "Accept": "text/plain"}); r.Code != http.StatusNotAcceptable {
		t.Errorf("bad accept expected 406, got %d", r.Code)
	}

	// initialize -> gets Mcp-Session-Id
	initRec := doMCP(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"cov"}}}`, map[string]string{"Content-Type": "application/json", "Accept": "application/json"})
	if initRec.Code != http.StatusOK {
		t.Fatalf("initialize failed: %d (%s)", initRec.Code, initRec.Body.String())
	}
	sessID := initRec.Header().Get(mcpSessionHeader)
	if sessID == "" {
		t.Fatal("expected Mcp-Session-Id header on initialize")
	}

	// tools/list filters out secret/*
	listRec := doMCP(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, map[string]string{"Content-Type": "application/json", "Accept": "application/json", mcpSessionHeader: sessID})
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), "secret/tool:hidden") {
		t.Fatalf("tools/list namespace filter failed: %d (%s)", listRec.Code, listRec.Body.String())
	}

	// tools/call via SSE-only Accept
	callParams, _ := json.Marshal(map[string]any{"name": "tool:mcp_cov@stable", "arguments": map[string]any{}})
	callBody := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":` + string(callParams) + `}`
	sseCall := doMCP(http.MethodPost, "/mcp", callBody, map[string]string{"Content-Type": "application/json", "Accept": "text/event-stream", mcpSessionHeader: sessID})
	if sseCall.Code != http.StatusOK || !strings.Contains(sseCall.Body.String(), "event: message") {
		t.Errorf("SSE tools/call failed: %d (%s)", sseCall.Code, sseCall.Body.String())
	}

	// unknown method
	unkRec := doMCP(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":4,"method":"no/such/method"}`, map[string]string{"Content-Type": "application/json", "Accept": "application/json", mcpSessionHeader: sessID})
	if unkRec.Code != http.StatusOK || !strings.Contains(unkRec.Body.String(), "error") {
		t.Errorf("unknown method expected JSON-RPC error, got %d (%s)", unkRec.Code, unkRec.Body.String())
	}

	// DELETE session & verify gone
	delRec := doMCP(http.MethodDelete, "/mcp", "", map[string]string{mcpSessionHeader: sessID})
	if delRec.Code != http.StatusOK && delRec.Code != http.StatusNoContent {
		t.Errorf("DELETE /mcp expected 200/204, got %d", delRec.Code)
	}
	if r := doMCP(http.MethodDelete, "/mcp", "", map[string]string{mcpSessionHeader: sessID}); r.Code != http.StatusNotFound {
		t.Errorf("re-DELETE /mcp expected 404, got %d", r.Code)
	}

	// Closed server rejects requests
	_ = srv.Close()
	if r := doMCP(http.MethodPost, "/mcp", `{}`, map[string]string{"Content-Type": "application/json"}); r.Code != http.StatusServiceUnavailable {
		t.Errorf("closed server POST expected 503, got %d", r.Code)
	}
	legRec := httptest.NewRecorder()
	srv.ServeLegacySSE(legRec, httptest.NewRequest(http.MethodGet, "/mcp/sse", nil))
	if legRec.Code != http.StatusServiceUnavailable {
		t.Errorf("closed server SSE expected 503, got %d", legRec.Code)
	}
}

func TestMCPCloneAndSSEGetCoverage(t *testing.T) {
	// cloneMCPMap across all typed slices/maps + cyclic detection
	m, err := cloneMCPMap(map[string]any{
		"ms":  map[string]string{"a": "b"},
		"ss":  []string{"x", "y"},
		"is":  []int{1, 2},
		"fs":  []float64{1.5},
		"ma":  []map[string]any{{"k": "v"}},
		"an":  []any{"a", 1, true, nil},
		"nil": nil,
		"nM":  map[string]string(nil),
		"nS":  []string(nil),
		"nI":  []int(nil),
		"nF":  []float64(nil),
		"nMA": []map[string]any(nil),
	})
	if err != nil || m == nil {
		t.Fatalf("cloneMCPMap failed: err=%v", err)
	}
	if got, err := cloneMCPMap(nil); err != nil || got != nil {
		t.Fatalf("expected nil map clone, got %v err=%v", got, err)
	}
	cyc := map[string]any{}
	cyc["self"] = cyc
	if _, err := cloneMCPMap(cyc); err == nil {
		t.Error("expected cyclic map rejected by cloneMCPMap")
	}
	cycSl := make([]any, 1)
	cycSl[0] = cycSl
	if _, err := cloneMCPMap(map[string]any{"s": cycSl}); err == nil {
		t.Error("expected cyclic slice rejected by cloneMCPMap")
	}

	// Open SSE stream + NotifyToolsListChanged + cancel cleanly
	st, _ := store.NewMemoryWALStore("")
	bus := events.NewMemoryBus(8)
	rt := alias.NewRouter(st, bus)
	srv := NewServer(st, rt, runtime.NewLocalRunner(), nil)
	defer func() { _ = srv.Close() }()

	// GET /mcp without Accept: text/event-stream -> 406
	badAccept := httptest.NewRecorder()
	badReq := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	badReq.Header.Set("Accept", "application/json")
	srv.ServeHTTP(badAccept, badReq)
	if badAccept.Code != http.StatusNotAcceptable {
		t.Errorf("GET /mcp without SSE accept expected 406, got %d", badAccept.Code)
	}
	// DELETE missing header -> 400
	badDel := httptest.NewRecorder()
	srv.ServeHTTP(badDel, httptest.NewRequest(http.MethodDelete, "/mcp", nil))
	if badDel.Code != http.StatusBadRequest {
		t.Errorf("DELETE /mcp without header expected 400, got %d", badDel.Code)
	}
	// Live GET /mcp SSE canceled immediately
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil).WithContext(ctx)
	req.Header.Set("Accept", "text/event-stream")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("GET /mcp SSE expected 200, got %d", rec.Code)
	}
	// Legacy SSE canceled immediately
	legReq := httptest.NewRequest(http.MethodGet, "/mcp/sse", nil).WithContext(ctx)
	legRec := httptest.NewRecorder()
	srv.ServeLegacySSE(legRec, legReq)
	if legRec.Code != http.StatusOK || !strings.Contains(legRec.Body.String(), "event: endpoint") {
		t.Errorf("ServeLegacySSE expected 200 with endpoint event, got %d (%s)", legRec.Code, legRec.Body.String())
	}
	srv.NotifyToolsListChanged(context.Background())
}
