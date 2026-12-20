package cluster

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/config"
	"github.com/evoregistry/evoregistry/internal/egress"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestClusterExtraStoreAndMiddlewareCoverage(t *testing.T) {
	// 1. CoreService with embedded storage + OTLP disabled + invalid storage driver
	if _, err := NewCoreService(CoreServiceConfig{Config: config.Config{StorageDriver: "bogus_drv"}}); err == nil {
		t.Fatal("expected error for unsupported storage driver")
	}
	cfg := config.DefaultDevConfig()
	cfg.StorageDriver = "embedded"
	cfg.DataDir = t.TempDir()
	cfg.EmbeddedDisableFsync = true
	core, err := NewCoreService(CoreServiceConfig{
		Config:              cfg,
		InternalToken:       "tok-x",
		AllowInsecureNoAuth: false,
		WebhookSecret:       "wh-x",
	})
	if err != nil {
		t.Fatalf("NewCoreService embedded failed: %v", err)
	}
	defer func() { _ = core.Close(context.Background()) }()

	h := core.Handler()
	doCore := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok-x")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		h.ServeHTTP(rec, req)
		return rec
	}

	// Internal store error & edge branches
	if r := doCore(http.MethodPut, "/v1/internal/store/artifacts", `{bad`); r.Code != http.StatusMethodNotAllowed && r.Code != http.StatusBadRequest {
		t.Errorf("bad artifact JSON expected 400/405, got %d", r.Code)
	}
	if r := doCore(http.MethodPut, "/v1/internal/store/routes", `{bad`); r.Code != http.StatusBadRequest {
		t.Errorf("bad route JSON expected 400, got %d", r.Code)
	}
	if r := doCore(http.MethodPut, "/v1/internal/store/snapshots", `{}`); r.Code != http.StatusMethodNotAllowed && r.Code != http.StatusBadRequest {
		t.Errorf("empty snapshot expected 400/405, got %d", r.Code)
	}
	if r := doCore(http.MethodPut, "/v1/internal/store/evolution-runs", `{}`); r.Code != http.StatusBadRequest {
		t.Errorf("empty evolution run expected 400, got %d", r.Code)
	}
	if r := doCore(http.MethodPut, "/v1/internal/store/skills", `{}`); r.Code != http.StatusBadRequest {
		t.Errorf("empty skill expected 400, got %d", r.Code)
	}
	if r := doCore(http.MethodPut, "/v1/internal/store/vcr", `{}`); r.Code != http.StatusBadRequest {
		t.Errorf("empty vcr expected 400, got %d", r.Code)
	}
	if r := doCore(http.MethodPut, "/v1/internal/store/approvals", `{}`); r.Code != http.StatusBadRequest {
		t.Errorf("empty approval expected 400, got %d", r.Code)
	}
	if r := doCore(http.MethodPost, "/v1/internal/store/outbox/missing/dispatched", ""); r.Code != http.StatusOK && r.Code != http.StatusBadRequest {
		t.Errorf("missing outbox dispatched unexpected code %d", r.Code)
	}
	if r := doCore(http.MethodPost, "/v1/internal/store/outbox/missing/requeue", ""); r.Code != http.StatusBadRequest {
		t.Errorf("missing outbox requeue expected 400, got %d", r.Code)
	}
	if r := doCore(http.MethodPost, "/v1/internal/store/outbox/missing/fail", `{"last_error":"x","max_retries":1}`); r.Code != http.StatusBadRequest {
		t.Errorf("missing outbox fail expected 400, got %d", r.Code)
	}
	if r := doCore(http.MethodPost, "/v1/internal/events/subscribe", `{"url":"http://127.0.0.1/x","event_types":["a"]}`); r.Code != http.StatusOK && r.Code != http.StatusBadRequest {
		t.Errorf("subscribe dev loopback unexpected code %d", r.Code)
	}
	tooMany := make([]string, 35)
	for i := range tooMany {
		tooMany[i] = "e"
	}
	if r := doCore(http.MethodPost, "/v1/internal/events/subscribe", `{"url":"http://gw.internal/x","event_types":["`+strings.Join(tooMany, `","`)+`"]}`); r.Code != http.StatusBadRequest {
		t.Errorf("subscribe >32 event_types expected 400, got %d", r.Code)
	}

	// Internal artifacts / routes / snapshots / runs / skills / approvals valid puts
	_ = core.Store.PutArtifact(store.ArtifactRecord{
		Artifact: v1.ToolArtifact{Name: "tool:cx", ContentHash: "sha256:cx1", ActorRole: v1.ActorHuman},
		State:    model.ArtifactActive,
	}, nil)
	if r := doCore(http.MethodGet, "/v1/internal/store/artifacts/sha256:cx1", ""); r.Code != http.StatusOK {
		t.Errorf("get artifact expected 200, got %d", r.Code)
	}
	if r := doCore(http.MethodGet, "/v1/internal/store/artifacts/missing", ""); r.Code != http.StatusNotFound {
		t.Errorf("get missing artifact expected 404, got %d", r.Code)
	}

	// Unauthorized internal requests
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/v1/internal/store/artifacts", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Errorf("missing token expected 401, got %d", recUnauth.Code)
	}

	// RuntimeService dev mode + container/microvm executor init + Close
	for _, em := range []string{"mock", "container", "wasmtime"} {
		rtSvc, err := NewRuntimeService(RuntimeServiceConfig{
			Mode:            "dev",
			ExecutorMode:    em,
			ContainerEngine: "docker",
			MicroVM:         runtime.MicroVMConfig{Backend: "wasmtime"},
			InternalToken:   "tok-rt",
		})
		if err != nil {
			t.Errorf("NewRuntimeService(%s) dev failed: %v", em, err)
			continue
		}
		if em == "mock" {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/v1/execute", strings.NewReader(`{"artifact":{"name":"tool:d"},"input":{"a":1}}`))
			req.Header.Set("Authorization", "Bearer tok-rt")
			rtSvc.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("dev runtime execute without store expected 200, got %d", rec.Code)
			}
		}
		_ = rtSvc.Close(context.Background())
	}

	// SandboxService container/microvm/custom exec init
	wb, err := events.NewWebhookBus(events.WebhookConfig{NodeID: "sb-wb", SigningSecret: "s"})
	if err != nil {
		t.Fatalf("NewWebhookBus failed: %v", err)
	}
	defer func() { _ = wb.Close() }()
	baseComp := ComponentServiceConfig{TargetCore: "http://core.x", InternalToken: "tok-x", WebhookSecret: "s", Bus: wb}
	sbCustom, err := NewSandboxService(SandboxServiceConfig{
		ComponentServiceConfig: baseComp,
		DriverName:             "container",
		Mode:                   "dev",
	})
	if err != nil {
		t.Fatalf("NewSandboxService container failed: %v", err)
	}
	// Hit componentMux webhook ingest branch
	recIng := httptest.NewRecorder()
	reqIng := httptest.NewRequest(http.MethodPost, "/v1/events/ingest", strings.NewReader(`{}`))
	sbCustom.Handler().ServeHTTP(recIng, reqIng)
	_ = sbCustom.Close(context.Background())

	// RemoteEventBus publish without URL succeeds locally / returns client
	_, _ = NewRemoteEventBus("", "", "", "", "n1", nil)
	// RemoteStore UpdateArtifactStateErr / GetRouteErr / GetArtifactErr
	mesh := newMeshTransport()
	mesh.register("core.x", h)
	client := &http.Client{Transport: mesh, Timeout: 2 * time.Second}
	rs := NewRemoteStore("http://core.x", "tok-x", client)
	if _, ok, err := rs.GetArtifactErr("sha256:cx1"); err != nil || !ok {
		t.Errorf("GetArtifactErr failed: ok=%v err=%v", ok, err)
	}
	if _, ok, err := rs.GetRouteErr("tool:missing@s"); err != nil || ok {
		t.Errorf("GetRouteErr missing unexpected: ok=%v err=%v", ok, err)
	}
	if list, err := rs.ListApprovalsErr(); err != nil || list == nil {
		t.Errorf("ListApprovalsErr failed: err=%v", err)
	}
	if _, ok, err := rs.GetApprovalErr("missing"); err != nil || ok {
		t.Errorf("GetApprovalErr missing unexpected: ok=%v err=%v", ok, err)
	}
	evt := cloudevents.NewEvent(cloudevents.EventRouteBound, "src", "tool:cx@s", nil)
	if _, err := rs.UpdateArtifactState("sha256:cx1", model.ArtifactDeprecated, nil, &evt); err != nil {
		t.Errorf("UpdateArtifactState deprecate failed: %v", err)
	}
	if _, err := rs.UpdateArtifactState("sha256:missing", model.ArtifactActive, nil, nil); err == nil {
		t.Error("expected error updating missing artifact")
	}

	// Oversized internal body -> 413
	bigRec := doCore(http.MethodPut, "/v1/internal/store/skills", `{"name":"`+strings.Repeat("a", maxInternalBodyBytes+10)+`"}`)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized internal body expected 413, got %d", bigRec.Code)
	}

	// proxyHook.Prepare & Finish using in-memory dummyListener (zero real OS TCP socket)
	px := egress.NewTransparentProxy(egress.NewVCRStore())
	ln := newDummyListener("127.0.0.1:18080")
	if err := px.Serve(ln); err != nil {
		t.Fatalf("TransparentProxy.Serve failed: %v", err)
	}
	defer func() { _ = px.Close(context.Background()) }()
	ph := &proxyHook{proxy: px}
	sess, err := ph.Prepare(v1.ToolArtifact{Name: "tool:px", SideEffectLevel: v1.SideEffectReadOnly}, false)
	if err != nil || sess == nil || sess.ProxyURL == "" {
		t.Fatalf("proxyHook.Prepare failed: sess=%+v err=%v", sess, err)
	}
	if sess.Finish == nil {
		t.Fatal("expected non-nil egress session Finish callback")
	}
	_ = sess.Finish()
}

type dummyListener struct {
	addr   net.Addr
	once   sync.Once
	closed chan struct{}
}

func newDummyListener(addr string) *dummyListener {
	return &dummyListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18080},
		closed: make(chan struct{}),
	}
}

func (l *dummyListener) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}

func (l *dummyListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *dummyListener) Addr() net.Addr { return l.addr }
