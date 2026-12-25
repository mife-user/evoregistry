package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/config"
	"github.com/evoregistry/evoregistry/internal/darwin"
	"github.com/evoregistry/evoregistry/internal/egress"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/gateway"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/mcp"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/netsec"
	"github.com/evoregistry/evoregistry/internal/observability"
	"github.com/evoregistry/evoregistry/internal/policy"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/sandbox"
	"github.com/evoregistry/evoregistry/internal/store"
	"github.com/evoregistry/evoregistry/internal/telemetry"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// CoreServiceConfig 配置独立的控制面 Core 微服务。
type CoreServiceConfig struct {
	Config                config.Config
	ServiceVersion        string
	InternalToken         string
	WebhookSecret         string
	AllowInsecureNoAuth   bool
	AllowPrivateSubscribe bool
	AllowedSubscribeHosts []string
	RuntimeURL            string
	TelemetryURL        string
	SeedDemo            bool
	Store               store.Store
	Bus                 events.EventBus
	HTTPClient          *http.Client
}

// CoreService 承载控制面账本、路由、Outbox、MCP 网关与内部 RPC 服务端。
type CoreService struct {
	cfg    CoreServiceConfig
	Store  store.Store
	Bus    events.EventBus
	Ledger *ledger.Service
	Relay  *ledger.OutboxRelay
	Router  *alias.Router
	Policy  *policy.Engine
	Metrics *observability.MetricsRegistry
	Tracer  *observability.Tracer
	OTLP    *observability.OTLPExporter
	MCP     *mcp.Server
}

// NewCoreService 创建并启动控制面 Core 微服务实例。
func NewCoreService(cfg CoreServiceConfig) (*CoreService, error) {
	st := cfg.Store
	var err error
	if st == nil {
		switch strings.ToLower(strings.TrimSpace(cfg.Config.StorageDriver)) {
		case "", "memory_wal":
			st, err = store.NewMemoryWALStore(cfg.Config.WALPath)
		case "embedded":
			dataDir := strings.TrimSpace(cfg.Config.DataDir)
			if dataDir == "" {
				dataDir = "./data/embedded"
			}
			st, err = store.NewEmbeddedStore(store.EmbeddedConfig{
				DataDir:        dataDir,
				AutoCompactOps: cfg.Config.EmbeddedAutoCompactOps,
				DisableFsync:   cfg.Config.EmbeddedDisableFsync,
			})
		case "postgres", "postgresql":
			st, err = store.OpenPostgres(context.Background(), cfg.Config.StorageDSN)
		default:
			return nil, fmt.Errorf("unsupported storage driver %q", cfg.Config.StorageDriver)
		}
		if err != nil {
			return nil, err
		}
	}

	secret := strings.TrimSpace(cfg.WebhookSecret)
	if secret == "" {
		secret = strings.TrimSpace(cfg.Config.EventBusWebhookSecret)
	}
	cfg.WebhookSecret = secret

	isDev := strings.EqualFold(strings.TrimSpace(cfg.Config.Mode), "dev")
	bus := cfg.Bus
	if bus == nil {
		bus, err = events.NewWebhookBus(events.WebhookConfig{
			NodeID:         "core-" + cfg.Config.NodeID,
			SigningSecret:  secret,
			RequireSecret:  !isDev && !cfg.AllowInsecureNoAuth,
			BlockLinkLocal: !isDev,
			HTTPClient:     cfg.HTTPClient,
		})
		if err != nil {
			if closer, ok := st.(io.Closer); ok && cfg.Store == nil {
				_ = closer.Close()
			}
			return nil, err
		}
	}

	led := ledger.NewServiceWithConfig(st, bus, cfg.Config.Outbox)
	rt := alias.NewRouter(st, bus)
	rt.RegisterSubscriptions(bus)

	var exec runtime.ToolExecutor = runtime.NewLocalRunner()
	if strings.TrimSpace(cfg.RuntimeURL) != "" {
		exec = NewRemoteExecutor(cfg.RuntimeURL, cfg.InternalToken, cfg.HTTPClient)
	}
	var tel mcp.TelemetryRecorder
	if strings.TrimSpace(cfg.TelemetryURL) != "" {
		tel = NewRemoteTelemetryRecorder(cfg.TelemetryURL, cfg.InternalToken, cfg.HTTPClient)
	}

	pol := policy.NewEngine(cfg.Config.PolicyRules)
	policySecret := strings.TrimSpace(cfg.Config.PolicyWebhookSecret)
	pol.SetDeliveryConfig(policy.DeliveryConfig{
		LiveDelivery:    cfg.Config.PolicyLiveDelivery,
		SigningSecret:   policySecret,
		CallbackBaseURL: cfg.Config.PolicyCallbackBaseURL,
		AllowPrivateIPs: cfg.Config.PolicyAllowPrivateIPs,
	})
	// 将已验签的 BYO 异步回调作为标准 CloudEvent 发布至事件总线，供外部订阅与后续 RBAC 审批流（P4-03）消费。
	pol.SetCallbackHandler(func(ctx context.Context, cb policy.CallbackRequest, rec policy.CallbackRecord) error {
		evt := cloudevents.NewEvent(
			"io.evoregistry.policy.callback.v1",
			"evoregistry://policy/callback",
			rec.Subject,
			map[string]any{
				"delivery_id":  cb.DeliveryID,
				"event_id":     rec.EventID,
				"content_hash": cb.ContentHash,
				"plugin":       rec.Plugin,
				"action":       cb.Action,
				"verdict":      cb.Verdict,
				"summary":      cb.Summary,
				"details":      cb.Details,
			},
		)
		return bus.Publish(ctx, evt)
	})
	pol.RegisterSubscriptions(bus)
	mcpSrv := mcp.NewServer(st, rt, exec, tel)
	mcpSrv.RegisterSubscriptions(bus)

	relay := ledger.NewOutboxRelay(st, bus, cfg.Config.Outbox)
	metrics := observability.NewMetricsRegistry()
	tracer := observability.NewTracer()
	var otlp *observability.OTLPExporter
	if strings.TrimSpace(cfg.Config.OTelTracesEndpoint) != "" || strings.TrimSpace(cfg.Config.OTelMetricsEndpoint) != "" {
		flushSec := cfg.Config.OTelFlushIntervalSec
		if flushSec <= 0 {
			flushSec = 15
		}
		otlp = observability.NewOTLPExporter(observability.OTLPExporterConfig{
			ServiceName:     cfg.Config.OTelServiceName,
			ServiceVersion:  cfg.ServiceVersion,
			TracesEndpoint:  cfg.Config.OTelTracesEndpoint,
			MetricsEndpoint: cfg.Config.OTelMetricsEndpoint,
			FlushInterval:   time.Duration(flushSec) * time.Second,
			HTTPClient:      cfg.HTTPClient,
		}, metrics, tracer)
	}
	svc := &CoreService{
		cfg:     cfg,
		Store:   st,
		Bus:     bus,
		Ledger:  led,
		Relay:   relay,
		Router:  rt,
		Policy:  pol,
		Metrics: metrics,
		Tracer:  tracer,
		OTLP:    otlp,
		MCP:     mcpSrv,
	}

	if cfg.SeedDemo && len(st.ListArtifacts()) == 0 {
		if err := svc.seedDefaultDemoTool(); err != nil {
			_ = svc.Close(context.Background())
			return nil, err
		}
	}
	if otlp != nil {
		otlp.Start(context.Background())
	}
	relay.Start(context.Background())
	return svc, nil
}

func (s *CoreService) seedDefaultDemoTool() error {
	art := v1.ToolArtifact{
		Name:            "tool:search_financial_report",
		Description:     "查询指定上市公司的年度财报营收指标（微服务拆分模式基线）",
		CreatedBy:       "human:seed",
		ActorRole:       v1.ActorHuman,
		CreatedAt:       time.Now().UTC(),
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage:     "ghcr.io/evoregistry/python-runner:3.11-slim",
			LockfileType:  "Pipfile.lock",
			LockfileHash:  "sha256:4b227777d4dd1fc6",
			TimeoutMS:     5000,
			MemoryLimitMB: 256,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.sec\.gov/v1/.*`},
			ForbiddenSyscalls: []string{"os.system", "subprocess.Popen", "eval", "exec"},
		},
		Contract: v1.ContractSpec{
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"ticker", "year"},
				"properties": map[string]any{
					"ticker": map[string]any{"type": "string"},
					"year":   map[string]any{"type": "integer"},
				},
			},
			OutputSchema: map[string]any{
				"type":     "object",
				"required": []string{"revenue_usd", "source_url"},
			},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: "def execute(params):\n    return {'revenue_usd': resp_json['data']['annual_revenue'], 'source_url': 'https://api.sec.gov/v1/company/' + params['ticker'] + '/financials'}\n",
		},
	}
	rec, err := s.Ledger.SeedActiveArtifact(art)
	if err != nil {
		if strings.Contains(err.Error(), "already exists") {
			s.Router.SyncFromStore()
			return nil
		}
		return err
	}
	_, err = s.Router.BindDirect("tool:search_financial_report@stable", art.Name, rec.Artifact.ContentHash, art.SideEffectLevel)
	return err
}

// Close 优雅停止 Core 服务资源。
func (s *CoreService) Close(ctx context.Context) error {
	var errs []error
	if s.Relay != nil {
		if err := s.Relay.Stop(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if s.OTLP != nil {
		if err := s.OTLP.Stop(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if s.MCP != nil {
		if err := s.MCP.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.cfg.Bus == nil {
		if closer, ok := s.Bus.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if s.cfg.Store == nil {
		if closer, ok := s.Store.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Handler 返回 Core 服务的 HTTP 路由处理器。
func (s *CoreService) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":    "ok",
			"component": "core",
			"outbox":    s.Relay.Running(),
		})
	})

	authPublic := func(w http.ResponseWriter, r *http.Request) bool {
		if s.cfg.AllowInsecureNoAuth {
			return true
		}
		tok := strings.TrimSpace(s.cfg.Config.AdminToken)
		if tok == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "admin_token not configured for public CoreService API (fail-closed)"})
			return false
		}
		return authorizeBearer(w, r, tok, false)
	}

	// 公开控制面与 MCP 端点（非 AllowInsecureNoAuth 模式强制鉴权）
	mux.HandleFunc("GET /v1/tools", func(w http.ResponseWriter, r *http.Request) {
		if !authPublic(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"artifacts": s.Ledger.ListArtifacts()})
	})
	mux.HandleFunc("GET /v1/routes", func(w http.ResponseWriter, r *http.Request) {
		if !authPublic(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"routes": s.Router.ListRoutes()})
	})
	mux.HandleFunc("GET /v1/incidents", func(w http.ResponseWriter, r *http.Request) {
		if !authPublic(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"snapshots":      s.Store.ListSnapshots(),
			"evolution_runs": s.Store.ListEvolutionRuns(),
			"policy_logs":    s.Policy.Logs(),
			"policy_stats":   s.Policy.Stats(),
		})
	})
	mux.HandleFunc("POST /v1/policy/callback", s.Policy.ServeCallbackHTTP)
	mux.HandleFunc("GET /v1/policy/callbacks", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"callbacks": s.Policy.PendingCallbacks(),
			"logs":      s.Policy.Logs(),
			"stats":     s.Policy.Stats(),
		})
	})
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		if !authPublic(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": s.Bus.RecentEvents(50)})
	})
	mux.Handle("/mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !authPublic(w, r) {
			return
		}
		s.MCP.ServeHTTP(w, r)
	}))
	mux.HandleFunc("GET /mcp/sse", func(w http.ResponseWriter, r *http.Request) {
		if !authPublic(w, r) {
			return
		}
		s.MCP.ServeLegacySSE(w, r)
	})

	if wb, ok := s.Bus.(*events.WebhookBus); ok {
		mux.HandleFunc("POST /v1/events/ingest", func(w http.ResponseWriter, r *http.Request) {
			if s.cfg.WebhookSecret == "" && !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
				return
			}
			wb.ServeHTTP(w, r)
		})
	}

	// 内部控制面 Store RPC
	mux.HandleFunc("POST /v1/internal/store/artifacts", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req putArtifactReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		if req.ClaimTTLMS < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "claim_ttl_ms must be non-negative"})
			return
		}
		var err error
		if fs, ok := s.Store.(store.OutboxFencedStore); ok && strings.TrimSpace(req.ClaimOwner) != "" && req.ClaimTTLMS > 0 {
			ttlMS := req.ClaimTTLMS
			if ttlMS > maxOutboxClaimTTLMS {
				ttlMS = maxOutboxClaimTTLMS
			}
			err = fs.PutArtifactWithOutboxClaim(req.Record, req.Outbox, req.ClaimOwner, time.Duration(ttlMS)*time.Millisecond)
		} else {
			err = s.Store.PutArtifact(req.Record, req.Outbox)
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/internal/store/artifacts", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"artifacts": s.Store.ListArtifacts()})
	})
	mux.HandleFunc("GET /v1/internal/store/artifacts/{hash}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		rec, ok := s.Store.GetArtifact(r.PathValue("hash"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "artifact not found"})
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})
	mux.HandleFunc("POST /v1/internal/store/artifacts/{hash}/state", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req updateArtifactStateReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		if req.ClaimTTLMS < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "claim_ttl_ms must be non-negative"})
			return
		}
		var rec store.ArtifactRecord
		var err error
		if fs, ok := s.Store.(store.OutboxFencedStore); ok && strings.TrimSpace(req.ClaimOwner) != "" && req.ClaimTTLMS > 0 {
			ttlMS := req.ClaimTTLMS
			if ttlMS > maxOutboxClaimTTLMS {
				ttlMS = maxOutboxClaimTTLMS
			}
			rec, err = fs.UpdateArtifactStateWithOutboxClaim(r.PathValue("hash"), req.To, req.Att, req.Outbox, req.ClaimOwner, time.Duration(ttlMS)*time.Millisecond)
		} else {
			rec, err = s.Store.UpdateArtifactState(r.PathValue("hash"), req.To, req.Att, req.Outbox)
		}
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, store.ErrArtifactTransitionConflict) {
				status = http.StatusConflict
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})
	mux.HandleFunc("GET /v1/internal/store/artifacts/{hash}/attestations", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"attestations": s.Store.ListAttestations(r.PathValue("hash"))})
	})
	mux.HandleFunc("POST /v1/internal/store/artifacts/{hash}/attestations", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req recordAttestationReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.Attestation.ID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "attestation id is required"})
			return
		}
		targetHash := r.PathValue("hash")
		if req.Attestation.ContentHash != "" && req.Attestation.ContentHash != targetHash {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "attestation content_hash mismatch"})
			return
		}
		ar, ok := s.Store.(store.AttestationRecorder)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "store does not support RecordAttestation"})
			return
		}
		if err := ar.RecordAttestation(targetHash, req.ExpectedState, req.Attestation); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrArtifactTransitionConflict) {
				status = http.StatusConflict
			} else if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "already exists") || strings.Contains(err.Error(), "required") || strings.Contains(err.Error(), "mismatch") {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"status": "ok"})
	})

	mux.HandleFunc("PUT /v1/internal/store/routes", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var rt v1.AliasRoute
		if !decodeInternalJSON(w, r, &rt) {
			return
		}
		if err := s.Store.PutRoute(rt); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.Router.SyncFromStore()
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("PUT /v1/internal/store/routes/cas", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req putRouteCASReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.Route.AliasURI) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "route alias_uri is required"})
			return
		}
		if req.ExpectedVersion < 0 || req.ClaimTTLMS < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "expected_version and claim_ttl_ms must be non-negative"})
			return
		}
		casStore, ok := s.Store.(store.RouteCASStore)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "store does not support PutRouteCAS"})
			return
		}
		ttlMS := req.ClaimTTLMS
		if ttlMS > maxOutboxClaimTTLMS {
			ttlMS = maxOutboxClaimTTLMS
		}
		updated, err := casStore.PutRouteCAS(req.ExpectedVersion, req.Route, req.Outbox, req.ClaimOwner, time.Duration(ttlMS)*time.Millisecond)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrRouteConflict) {
				status = http.StatusConflict
			} else if strings.Contains(err.Error(), "required") || strings.Contains(err.Error(), "non-negative") || strings.Contains(err.Error(), "already exists") || strings.Contains(err.Error(), "duplicate key") {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
		s.Router.SyncFromStore()
		writeJSON(w, http.StatusOK, updated)
	})
	mux.HandleFunc("POST /v1/internal/store/routes/delete", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req deleteRouteOutboxReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.AliasURI) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "route alias_uri is required"})
			return
		}
		if req.ClaimTTLMS < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "claim_ttl_ms must be non-negative"})
			return
		}
		casStore, ok := s.Store.(store.RouteCASStore)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "store does not support DeleteRouteWithOutbox"})
			return
		}
		ttlMS := req.ClaimTTLMS
		if ttlMS > maxOutboxClaimTTLMS {
			ttlMS = maxOutboxClaimTTLMS
		}
		if err := casStore.DeleteRouteWithOutbox(req.AliasURI, req.Outbox, req.ClaimOwner, time.Duration(ttlMS)*time.Millisecond); err != nil {
			status := http.StatusInternalServerError
			if strings.Contains(err.Error(), "required") || strings.Contains(err.Error(), "already exists") {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
		s.Router.SyncFromStore()
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})
	mux.HandleFunc("GET /v1/internal/store/routes", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if rs, ok := s.Store.(interface {
			ListRoutesErr() ([]v1.AliasRoute, error)
		}); ok {
			routes, err := rs.ListRoutesErr()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"routes": routes})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"routes": s.Store.ListRoutes()})
	})
	mux.HandleFunc("GET /v1/internal/store/routes/by-uri", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		rt, ok := s.Store.GetRoute(r.URL.Query().Get("uri"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "route not found"})
			return
		}
		writeJSON(w, http.StatusOK, rt)
	})

	mux.HandleFunc("POST /v1/internal/store/snapshots", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var snap v1.ForensicSnapshot
		if !decodeInternalJSON(w, r, &snap) {
			return
		}
		if err := s.Store.PutSnapshot(snap); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/internal/store/snapshots", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"snapshots": s.Store.ListSnapshots()})
	})
	mux.HandleFunc("GET /v1/internal/store/snapshots/latest", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		snap, ok := s.Store.LatestSnapshotForHash(r.URL.Query().Get("hash"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "snapshot not found"})
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})
	mux.HandleFunc("GET /v1/internal/store/snapshots/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		snap, ok := s.Store.GetSnapshot(r.PathValue("id"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "snapshot not found"})
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("PUT /v1/internal/store/evolution-runs", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var run v1.EvolutionRun
		if !decodeInternalJSON(w, r, &run) {
			return
		}
		if err := s.Store.PutEvolutionRun(run); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("PUT /v1/internal/store/evolution-runs/cas", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req putEvolutionRunCASReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.Run.RunID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "evolution run_id is required"})
			return
		}
		if req.ExpectedVersion < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "expected_version must be non-negative"})
			return
		}
		casStore, ok := s.Store.(store.EvolutionRunCASStore)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "store does not support PutEvolutionRunCAS"})
			return
		}
		updated, err := casStore.PutEvolutionRunCAS(req.ExpectedVersion, req.Run)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrEvolutionRunConflict) {
				status = http.StatusConflict
			} else if strings.Contains(err.Error(), "required") || strings.Contains(err.Error(), "non-negative") {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, updated)
	})
	mux.HandleFunc("GET /v1/internal/store/evolution-runs", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"evolution_runs": s.Store.ListEvolutionRuns()})
	})
	mux.HandleFunc("GET /v1/internal/store/evolution-runs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		run, ok := s.Store.GetEvolutionRun(r.PathValue("id"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "evolution run not found"})
			return
		}
		writeJSON(w, http.StatusOK, run)
	})

	mux.HandleFunc("PUT /v1/internal/store/skills", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var sk v1.SkillSpec
		if !decodeInternalJSON(w, r, &sk) {
			return
		}
		if err := s.Store.PutSkill(sk); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/internal/store/skills", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"skills": s.Store.ListSkills()})
	})
	mux.HandleFunc("GET /v1/internal/store/skills/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		sk, ok := s.Store.GetSkill(r.PathValue("name"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "skill not found"})
			return
		}
		writeJSON(w, http.StatusOK, sk)
	})

	mux.HandleFunc("GET /v1/internal/store/outbox", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"records": s.Store.ListOutbox()})
	})
	mux.HandleFunc("GET /v1/internal/store/outbox/pending", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		now := time.Now().UTC()
		if raw := strings.TrimSpace(r.URL.Query().Get("now")); raw != "" {
			parsed, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid now timestamp (RFC3339Nano expected)"})
				return
			}
			now = parsed.UTC()
		}
		writeJSON(w, http.StatusOK, map[string]any{"records": s.Store.ListPendingOutbox(now)})
	})
	mux.HandleFunc("GET /v1/internal/store/outbox/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		rec, ok := s.Store.GetOutbox(r.PathValue("id"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "outbox record not found"})
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})
	mux.HandleFunc("POST /v1/internal/store/outbox/{id}/claim", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req outboxClaimReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		if req.TTLMS < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "ttl_ms must be non-negative"})
			return
		}
		ttlMS := req.TTLMS
		if ttlMS < 1000 {
			ttlMS = 1000
		} else if ttlMS > maxOutboxClaimTTLMS {
			ttlMS = maxOutboxClaimTTLMS
		}
		var claimed bool
		if fs, ok := s.Store.(store.OutboxFencedStore); ok && strings.TrimSpace(req.OwnerToken) != "" {
			claimed = fs.TryClaimOutboxOwned(r.PathValue("id"), req.OwnerToken, time.Duration(ttlMS)*time.Millisecond)
		} else {
			claimed = s.Store.TryClaimOutbox(r.PathValue("id"), time.Duration(ttlMS)*time.Millisecond)
		}
		writeJSON(w, http.StatusOK, map[string]any{"claimed": claimed})
	})
	mux.HandleFunc("POST /v1/internal/store/outbox/{id}/release", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req outboxReleaseReq
		if r.Body != nil {
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid release request body"})
				return
			}
			if trimmed := strings.TrimSpace(string(raw)); trimmed != "" {
				dec := json.NewDecoder(strings.NewReader(trimmed))
				if err := dec.Decode(&req); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
					return
				}
				if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unexpected trailing JSON payload"})
					return
				}
			}
		}
		if fs, ok := s.Store.(store.OutboxFencedStore); ok && strings.TrimSpace(req.OwnerToken) != "" {
			fs.ReleaseOutboxClaimOwned(r.PathValue("id"), req.OwnerToken)
		} else {
			s.Store.ReleaseOutboxClaim(r.PathValue("id"))
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/internal/store/outbox/{id}/dispatched", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if err := s.Store.MarkOutboxDispatched(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/internal/store/outbox/{id}/fail", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req outboxFailureReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		var rec store.OutboxRecord
		var err error
		if fs, ok := s.Store.(store.OutboxFencedStore); ok && strings.TrimSpace(req.OwnerToken) != "" {
			rec, err = fs.RecordOutboxFailureOwned(r.PathValue("id"), req.OwnerToken, req.LastError, req.NextAttempt, req.MaxRetries)
		} else {
			rec, err = s.Store.RecordOutboxFailure(r.PathValue("id"), req.LastError, req.NextAttempt, req.MaxRetries)
		}
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, store.ErrOutboxLeaseLost) {
				status = http.StatusConflict
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})
	mux.HandleFunc("POST /v1/internal/store/outbox/{id}/requeue", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		rec, err := s.Store.RequeueDeadLetter(r.PathValue("id"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})

	// 内部事件总线发布与 Webhook 订阅注册
	mux.HandleFunc("PUT /v1/internal/store/vcr", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var c v1.VCRCassette
		if !decodeInternalJSON(w, r, &c) {
			return
		}
		if err := s.Store.PutVCRCassette(c); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/internal/store/vcr", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"cassettes": s.Store.ListVCRCassettes()})
	})
	mux.HandleFunc("GET /v1/internal/store/vcr/by-key", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		c, ok := s.Store.GetVCRCassette(r.URL.Query().Get("key"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "vcr cassette not found"})
			return
		}
		writeJSON(w, http.StatusOK, c)
	})
	mux.HandleFunc("DELETE /v1/internal/store/vcr/by-key", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if err := s.Store.DeleteVCRCassette(r.URL.Query().Get("key")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})
	mux.HandleFunc("PUT /v1/internal/store/approvals", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var ap v1.ApprovalRequest
		if !decodeInternalJSON(w, r, &ap) {
			return
		}
		if err := s.Store.PutApproval(ap); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/internal/store/approvals", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if ext, ok := s.Store.(store.ApprovalStoreExt); ok {
			list, err := ext.ListApprovalsErr()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"approvals": list})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"approvals": s.Store.ListApprovals()})
	})
	mux.HandleFunc("GET /v1/internal/store/approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if ext, ok := s.Store.(store.ApprovalStoreExt); ok {
			ap, found, err := ext.GetApprovalErr(r.PathValue("id"))
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			if !found {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval not found"})
				return
			}
			writeJSON(w, http.StatusOK, ap)
			return
		}
		ap, ok := s.Store.GetApproval(r.PathValue("id"))
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "approval not found"})
			return
		}
		writeJSON(w, http.StatusOK, ap)
	})
	mux.HandleFunc("PUT /v1/internal/store/approvals/{id}/cas", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req approvalCASReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		if req.Approval.ID == "" {
			req.Approval.ID = r.PathValue("id")
		} else if req.Approval.ID != r.PathValue("id") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "approval id mismatch"})
			return
		}
		if strings.TrimSpace(req.ExpectedStatus) == "" || strings.TrimSpace(req.Approval.Status) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "expected_status and approval.status are required"})
			return
		}
		ext, ok := s.Store.(store.ApprovalStoreExt)
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "store does not support UpdateApprovalCAS"})
			return
		}
		if err := ext.UpdateApprovalCAS(req.ExpectedStatus, req.Approval); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrApprovalConflict) {
				status = http.StatusConflict
			} else if strings.Contains(err.Error(), "required") {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("DELETE /v1/internal/store/artifacts/{hash}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if err := s.Store.DeleteArtifact(r.PathValue("hash")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})
	mux.HandleFunc("DELETE /v1/internal/store/routes/by-uri", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if err := s.Store.DeleteRoute(r.URL.Query().Get("alias_uri")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})
	mux.HandleFunc("DELETE /v1/internal/store/skills/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if err := s.Store.DeleteSkill(r.PathValue("name")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})
	mux.HandleFunc("DELETE /v1/internal/store/snapshots/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if err := s.Store.DeleteSnapshot(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})
	mux.HandleFunc("DELETE /v1/internal/store/runs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if err := s.Store.DeleteEvolutionRun(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})
	mux.HandleFunc("DELETE /v1/internal/store/approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if err := s.Store.DeleteApproval(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})
	mux.HandleFunc("DELETE /v1/internal/store/outbox/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		if err := s.Store.DeleteOutbox(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
	})

	mux.HandleFunc("POST /v1/internal/events/publish", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var evt cloudevents.Event
		if !decodeInternalJSON(w, r, &evt) {
			return
		}
		if strings.TrimSpace(evt.ID) == "" || strings.TrimSpace(evt.Type) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "event id and type are required"})
			return
		}
		if err := s.Bus.Publish(r.Context(), evt); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "published", "id": evt.ID})
	})

	mux.HandleFunc("POST /v1/internal/events/subscribe", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req subscribeWebhookReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		wb, ok := s.Bus.(*events.WebhookBus)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "core event bus is not webhook"})
			return
		}
		subURL := strings.TrimSpace(req.URL)
		parsedURL, err := url.Parse(subURL)
		if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" || parsedURL.User != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid subscribe url (http/https required, no embedded credentials)"})
			return
		}
		if len(req.EventTypes) > 32 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "too many event_types (max 32)"})
			return
		}
		for _, et := range req.EventTypes {
			if strings.TrimSpace(et) == "" || strings.ContainsAny(et, "\r\n\x00") {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid event_type in subscribe request"})
				return
			}
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(parsedURL.Hostname(), "["), "]"))
		allowPrivate := strings.EqualFold(strings.TrimSpace(s.cfg.Config.Mode), "dev") || s.cfg.AllowPrivateSubscribe || s.cfg.AllowInsecureNoAuth
		if err := netsec.ValidateHostWithOptions(host, allowPrivate, true); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("subscribe url blocked by SSRF guard: %v", err)})
			return
		}
		hostAllowed := len(s.cfg.AllowedSubscribeHosts) == 0 && allowPrivate
		if len(s.cfg.AllowedSubscribeHosts) > 0 {
			for _, allowed := range s.cfg.AllowedSubscribeHosts {
				a := strings.ToLower(strings.TrimSpace(allowed))
				if a == "" {
					continue
				}
				if host == a || (strings.HasPrefix(a, ".") && strings.HasSuffix(host, a)) {
					hostAllowed = true
					break
				}
			}
		}
		if !hostAllowed {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("subscribe host %q is not in allowed_subscribe_hosts", host)})
			return
		}
		ttlSec := req.TTLSeconds
		if ttlSec <= 0 {
			ttlSec = 1800
		} else if ttlSec < 60 {
			ttlSec = 60
		} else if ttlSec > 86400 {
			ttlSec = 86400
		}
		if err := wb.AddEndpoint(events.WebhookEndpoint{
			URL:        subURL,
			EventTypes: req.EventTypes,
			Secret:     s.cfg.WebhookSecret,
			Timeout:    8 * time.Second,
			MaxRetries: 2,
			ExpiresAt:  time.Now().UTC().Add(time.Duration(ttlSec) * time.Second),
		}); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "subscribed", "url": subURL, "ttl_seconds": ttlSec})
	})

	mux.HandleFunc("GET /metrics", s.Metrics.PrometheusHandler(func() {
		var quarantined float64
		for _, rt := range s.Router.ListRoutes() {
			if rt.Mode == "quarantined_open" {
				quarantined++
			}
		}
		s.Metrics.SetGauge("evoregistry_routes_quarantined", "Number of routes currently in quarantined_open state.", nil, quarantined)

		var pendingApprovals float64
		for _, ap := range s.Store.ListApprovals() {
			if ap.Status == "pending" {
				pendingApprovals++
			}
		}
		s.Metrics.SetGauge("evoregistry_approvals_pending", "Number of pending human approval requests.", nil, pendingApprovals)

		var pendingOutbox float64
		for _, ev := range s.Store.ListOutbox() {
			if ev.Status == "pending" || ev.Status == "" {
				pendingOutbox++
			}
		}
		s.Metrics.SetGauge("evoregistry_outbox_pending", "Number of pending transactional outbox events.", nil, pendingOutbox)

		runCounts := map[string]float64{
			"open":        0,
			"mutating":    0,
			"verifying":   0,
			"promoted":    0,
			"quarantined": 0,
		}
		for _, run := range s.Store.ListEvolutionRuns() {
			runCounts[run.State]++
		}
		for state, cnt := range runCounts {
			s.Metrics.SetGauge("evoregistry_darwin_runs", "Current count of Darwin evolution runs by state.", map[string]string{"state": state}, cnt)
		}
	}))

	return observability.HTTPMiddleware(s.Metrics, s.Tracer, mux)
}

// RuntimeServiceConfig 配置独立的数据面 Runtime 执行池微服务。
type RuntimeServiceConfig struct {
	Mode                string
	ExecutorMode        string
	ContainerEngine     string
	ContainerNetwork    string
	ProxyHost           string
	Container           runtime.ContainerConfig
	MicroVM             runtime.MicroVMConfig
	EgressProxyAddr     string
	AllowedFSRoots      []string
	InternalToken       string
	AllowInsecureNoAuth bool
	CoreURL             string
	Store               store.Store
	HTTPClient          *http.Client
	CustomExecutor      runtime.ToolExecutor // 可选注入自定义执行器（便于测试或扩展）
}

// RuntimeService 承载工具沙盒/生产执行与透明 Egress 代理。
type RuntimeService struct {
	cfg         RuntimeServiceConfig
	Store       store.Store
	LocalRunner *runtime.LocalRunner
	VCR         *egress.VCRStore
	EgressProxy *egress.TransparentProxy
	Executor    runtime.ToolExecutor
}

func NewRuntimeService(cfg RuntimeServiceConfig) (*RuntimeService, error) {
	vcr := egress.NewVCRStore()
	localRunner := runtime.NewLocalRunner()

	var proxy *egress.TransparentProxy
	var hook runtime.EgressHook
	mode := strings.TrimSpace(cfg.ExecutorMode)
	if mode == "" {
		mode = "mock"
	}
	if mode == "subprocess" || mode == "container" || mode == "microvm" || mode == "firecracker" || mode == "wasmtime" {
		addr := strings.TrimSpace(cfg.EgressProxyAddr)
		if addr == "" {
			addr = "127.0.0.1:0"
		}
		proxy = egress.NewTransparentProxy(vcr)
		if err := proxy.Start(addr); err != nil {
			return nil, err
		}
		hook = &proxyHook{proxy: proxy}
	}

	var exec runtime.ToolExecutor = localRunner
	if cfg.CustomExecutor != nil {
		exec = cfg.CustomExecutor
	} else {
		switch mode {
		case "mock":
		case "subprocess":
			exec = runtime.NewSubprocessExecutor(runtime.SubprocessConfig{Egress: hook, AllowedFSRoots: cfg.AllowedFSRoots})
		case "container":
			ctrCfg := cfg.Container
			if ctrCfg.Engine == "" {
				ctrCfg.Engine = cfg.ContainerEngine
			}
			if ctrCfg.NetworkName == "" {
				ctrCfg.NetworkName = cfg.ContainerNetwork
			}
			if ctrCfg.ProxyHost == "" {
				ctrCfg.ProxyHost = cfg.ProxyHost
			}
			if len(ctrCfg.AllowedFSRoots) == 0 && len(cfg.AllowedFSRoots) > 0 {
				ctrCfg.AllowedFSRoots = append([]string(nil), cfg.AllowedFSRoots...)
			}
			if !strings.EqualFold(strings.TrimSpace(cfg.Mode), "dev") {
				ctrCfg.RequireIsolatedNetwork = true
			}
			ctrCfg.Egress = hook
			exec = runtime.NewContainerExecutor(ctrCfg)
		case "microvm", "firecracker", "wasmtime":
			vmCfg := cfg.MicroVM
			if mode == "firecracker" || mode == "wasmtime" {
				vmCfg.Backend = mode
			}
			switch strings.ToLower(strings.TrimSpace(vmCfg.Backend)) {
			case "", "auto", "firecracker", "wasmtime":
			default:
				if proxy != nil {
					_ = proxy.Close(context.Background())
				}
				return nil, fmt.Errorf("unsupported microvm backend %q (expected auto, firecracker, or wasmtime)", vmCfg.Backend)
			}
			vmCfg.Egress = hook
			exec = runtime.NewMicroVMExecutor(vmCfg)
		default:
			if proxy != nil {
				_ = proxy.Close(context.Background())
			}
			return nil, fmt.Errorf("unsupported executor mode %q", cfg.ExecutorMode)
		}
	}

	st := cfg.Store
	if st == nil && strings.TrimSpace(cfg.CoreURL) != "" {
		st = NewRemoteStore(cfg.CoreURL, cfg.InternalToken, cfg.HTTPClient)
	}
	isDev := strings.EqualFold(strings.TrimSpace(cfg.Mode), "dev")
	if st == nil && !isDev && !cfg.AllowInsecureNoAuth {
		if proxy != nil {
			_ = proxy.Close(context.Background())
		}
		return nil, errors.New("runtime service requires Store or CoreURL in non-dev mode (fail-closed)")
	}

	return &RuntimeService{
		cfg:         cfg,
		Store:       st,
		LocalRunner: localRunner,
		VCR:         vcr,
		EgressProxy: proxy,
		Executor:    exec,
	}, nil
}

func (s *RuntimeService) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "component": "runtime"})
	})
	mux.HandleFunc("POST /v1/execute", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req executeToolReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		execArtifact := req.Artifact
		if s.Store == nil {
			isDev := strings.EqualFold(strings.TrimSpace(s.cfg.Mode), "dev")
			if !isDev && !s.cfg.AllowInsecureNoAuth {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "runtime ledger store unavailable (fail-closed)"})
				return
			}
		} else {
			h := strings.TrimSpace(req.Artifact.ContentHash)
			if h == "" {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "artifact content_hash is required for ledger verification"})
				return
			}
			var rec store.ArtifactRecord
			var ok bool
			var lookupErr error
			if rs, isRemote := s.Store.(*RemoteStore); isRemote {
				rec, ok, lookupErr = rs.GetArtifactErr(h)
			} else {
				rec, ok = s.Store.GetArtifact(h)
			}
			if lookupErr != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": fmt.Sprintf("ledger verification failed: %v", lookupErr)})
				return
			}
			if !ok {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "artifact not found in ledger"})
				return
			}
			if rec.Artifact.ContentHash != "" && rec.Artifact.ContentHash != h {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "ledger artifact content_hash mismatch"})
				return
			}
			if rec.State != model.ArtifactActive {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": fmt.Sprintf("artifact state %q is not active", rec.State)})
				return
			}
			// 强制以账本权威制品为准，禁止执行请求体伪造的源码或安全清单
			execArtifact = rec.Artifact
		}
		res := s.Executor.Execute(r.Context(), execArtifact, req.Input)
		writeJSON(w, http.StatusOK, res)
	})
	return mux
}

func (s *RuntimeService) Close(ctx context.Context) error {
	if s.EgressProxy != nil {
		return s.EgressProxy.Close(ctx)
	}
	return nil
}

type proxyHook struct{ proxy *egress.TransparentProxy }

func (h *proxyHook) Prepare(artifact v1.ToolArtifact, replayVCR bool) (*runtime.EgressSession, error) {
	sessID, proxyURL, err := h.proxy.StartSession(artifact, replayVCR)
	if err != nil {
		return nil, err
	}
	return &runtime.EgressSession{
		ProxyURL: proxyURL,
		Finish: func() runtime.EgressSummary {
			sum := h.proxy.EndSession(sessID)
			return runtime.EgressSummary{
				LastExchange: sum.LastExchange,
				BlockedError: sum.BlockedError,
			}
		},
	}, nil
}

// ComponentServiceConfig 配置 Gateway / Sandbox / Telemetry / Worker 等远端微服务公共参数。
type ComponentServiceConfig struct {
	TargetCore          string
	AdvertiseURL        string // 完整入站回调 URL（如 http://gateway:8080/v1/events/ingest）
	InternalToken       string
	WebhookSecret       string
	AllowInsecureNoAuth bool
	RequirePythonAST    bool
	AllowedFSRoots      []string
	NodeID              string
	HTTPClient          *http.Client
	Bus                 events.EventBus // 可选直接注入 NATSBus 等
}

// GatewayService 运行独立的双锁安全审计网关微服务。
type GatewayService struct {
	cfg     ComponentServiceConfig
	Store   *RemoteStore
	Bus     events.EventBus
	Gateway *gateway.SecurityGateway
	stopReg func()
}

func NewGatewayService(cfg ComponentServiceConfig) (*GatewayService, error) {
	st := NewRemoteStore(cfg.TargetCore, cfg.InternalToken, cfg.HTTPClient)
	bus, rbus, err := initComponentBus(cfg, "gateway", []string{cloudevents.EventArtifactDraftCreated})
	if err != nil {
		return nil, err
	}
	led := ledger.NewService(st, bus)
	gw := gateway.NewSecurityGateway(st, led)
	gw.SetRequirePythonAST(cfg.RequirePythonAST)
	gw.SetAllowedFSRoots(cfg.AllowedFSRoots)
	gw.RegisterSubscriptions(bus)
	stopReg, err := startWebhookSubscriptionLoop(rbus, cfg.AdvertiseURL, []string{cloudevents.EventArtifactDraftCreated}, true)
	if err != nil {
		_ = rbus.Close()
		return nil, err
	}
	return &GatewayService{cfg: cfg, Store: st, Bus: bus, Gateway: gw, stopReg: stopReg}, nil
}

func (s *GatewayService) Handler() http.Handler {
	return componentMux("gateway", s.Bus, s.cfg)
}

func (s *GatewayService) Close(_ context.Context) error {
	if s.stopReg != nil {
		s.stopReg()
	}
	if s.cfg.Bus == nil {
		if closer, ok := s.Bus.(io.Closer); ok {
			return closer.Close()
		}
	}
	return nil
}

// SandboxServiceConfig 配置独立 Sandbox 微服务。
type SandboxServiceConfig struct {
	ComponentServiceConfig
	Mode            string
	EgressProxyAddr string
	AllowedFSRoots  []string
	DriverName      string // mock | subprocess | container | microvm | firecracker | wasmtime
	Container       runtime.ContainerConfig
	MicroVM         runtime.MicroVMConfig
	CustomExec      runtime.ToolExecutor
}

// SandboxService 运行独立的崩溃流量回放沙盒微服务。
type SandboxService struct {
	cfg         SandboxServiceConfig
	Store       *RemoteStore
	Bus         events.EventBus
	VCR         *egress.VCRStore
	EgressProxy *egress.TransparentProxy
	LocalRunner *runtime.LocalRunner
	Runner      *sandbox.Runner
	stopReg     func()
}

func NewSandboxService(cfg SandboxServiceConfig) (*SandboxService, error) {
	st := NewRemoteStore(cfg.TargetCore, cfg.InternalToken, cfg.HTTPClient)
	bus, rbus, err := initComponentBus(cfg.ComponentServiceConfig, "sandbox", []string{cloudevents.EventArtifactAuditPassed})
	if err != nil {
		return nil, err
	}
	vcr := egress.NewPersistentVCRStore(st)
	var egressProxy *egress.TransparentProxy
	var egressHook runtime.EgressHook
	drvLower := strings.ToLower(strings.TrimSpace(cfg.DriverName))
	if drvLower == "subprocess" || drvLower == "local_subprocess" || drvLower == "container" || drvLower == "microvm" || drvLower == "firecracker" || drvLower == "wasmtime" {
		proxyAddr := strings.TrimSpace(cfg.EgressProxyAddr)
		if proxyAddr == "" {
			proxyAddr = "127.0.0.1:0"
		}
		egressProxy = egress.NewTransparentProxy(vcr)
		if err := egressProxy.Start(proxyAddr); err != nil {
			if rbus != nil {
				_ = rbus.Close()
			}
			return nil, err
		}
		egressHook = &proxyHook{proxy: egressProxy}
	}

	localRunner := runtime.NewLocalRunner()
	var sbDriver sandbox.SandboxDriver
	if cfg.CustomExec != nil {
		sbDriver = sandbox.NewLocalDriverWithName(cfg.CustomExec, "custom-sandbox")
	} else {
		switch drvLower {
		case "", "mock":
			sbDriver = sandbox.NewLocalDriverWithName(localRunner, "tier0-local-mock")
		case "subprocess", "local_subprocess":
			sbDriver = sandbox.NewLocalDriverWithName(runtime.NewSubprocessExecutor(runtime.SubprocessConfig{Egress: egressHook, AllowedFSRoots: cfg.AllowedFSRoots}).WithReplayVCR(true), "tier0-local-subprocess")
		case "container":
			ctrCfg := cfg.Container
			if len(ctrCfg.AllowedFSRoots) == 0 && len(cfg.AllowedFSRoots) > 0 {
				ctrCfg.AllowedFSRoots = append([]string(nil), cfg.AllowedFSRoots...)
			}
			if !strings.EqualFold(strings.TrimSpace(cfg.Mode), "dev") {
				ctrCfg.RequireIsolatedNetwork = true
			}
			ctrCfg.Egress = egressHook
			sbDriver = sandbox.NewContainerDriver(runtime.NewContainerExecutor(ctrCfg))
		case "microvm", "firecracker", "wasmtime":
			vmCfg := cfg.MicroVM
			if drvLower == "firecracker" || drvLower == "wasmtime" {
				vmCfg.Backend = drvLower
			}
			switch strings.ToLower(strings.TrimSpace(vmCfg.Backend)) {
			case "", "auto", "firecracker", "wasmtime":
			default:
				if egressProxy != nil {
					_ = egressProxy.Close(context.Background())
				}
				if rbus != nil {
					_ = rbus.Close()
				}
				return nil, fmt.Errorf("unsupported microvm backend %q (expected auto, firecracker, or wasmtime)", vmCfg.Backend)
			}
			vmCfg.Egress = egressHook
			sbDriver = sandbox.NewMicroVMDriver(runtime.NewMicroVMExecutor(vmCfg))
		default:
			if egressProxy != nil {
				_ = egressProxy.Close(context.Background())
			}
			if rbus != nil {
				_ = rbus.Close()
			}
			return nil, fmt.Errorf("unsupported sandbox driver %q", cfg.DriverName)
		}
	}
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	rt.RegisterSubscriptions(bus)
	runner := sandbox.NewRunner(sbDriver, st, led, rt)
	runner.RegisterSubscriptions(bus)
	stopReg, err := startWebhookSubscriptionLoop(rbus, cfg.AdvertiseURL, []string{
		cloudevents.EventArtifactAuditPassed,
		cloudevents.EventRouteBound,
		cloudevents.EventRoutePromoted,
		cloudevents.EventRouteRolledBack,
		cloudevents.EventRouteUnquarantined,
	}, true)
	if err != nil {
		if egressProxy != nil {
			_ = egressProxy.Close(context.Background())
		}
		_ = rbus.Close()
		return nil, err
	}
	return &SandboxService{
		cfg:         cfg,
		Store:       st,
		Bus:         bus,
		VCR:         vcr,
		EgressProxy: egressProxy,
		LocalRunner: localRunner,
		Runner:      runner,
		stopReg:     stopReg,
	}, nil
}

func (s *SandboxService) Handler() http.Handler {
	return componentMux("sandbox", s.Bus, s.cfg.ComponentServiceConfig)
}

func (s *SandboxService) Close(ctx context.Context) error {
	var errs []error
	if s.stopReg != nil {
		s.stopReg()
	}
	if s.EgressProxy != nil {
		if err := s.EgressProxy.Close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if s.cfg.Bus == nil {
		if closer, ok := s.Bus.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// TelemetryServiceConfig 配置独立 Telemetry 微服务。
type TelemetryServiceConfig struct {
	ComponentServiceConfig
	TelemetryConfig telemetry.Config
}

// TelemetryService 运行独立的脱敏遥测与 SLA 熔断微服务。
type TelemetryService struct {
	cfg       TelemetryServiceConfig
	Store     *RemoteStore
	Bus       events.EventBus
	Collector *telemetry.Collector
	stopReg   func()
}

func NewTelemetryService(cfg TelemetryServiceConfig) (*TelemetryService, error) {
	st := NewRemoteStore(cfg.TargetCore, cfg.InternalToken, cfg.HTTPClient)
	bus, rbus, err := initComponentBus(cfg.ComponentServiceConfig, "telemetry", nil)
	if err != nil {
		return nil, err
	}
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	rt.RegisterSubscriptions(bus)
	stopReg, err := startWebhookSubscriptionLoop(rbus, cfg.AdvertiseURL, []string{
		cloudevents.EventRouteBound,
		cloudevents.EventRoutePromoted,
		cloudevents.EventRouteRolledBack,
	}, false)
	if err != nil {
		_ = rbus.Close()
		return nil, err
	}
	col := telemetry.NewCollector(cfg.TelemetryConfig, st, led, rt, bus)
	return &TelemetryService{cfg: cfg, Store: st, Bus: bus, Collector: col, stopReg: stopReg}, nil
}

func (s *TelemetryService) Handler() http.Handler {
	mux := componentMux("telemetry", s.Bus, s.cfg.ComponentServiceConfig)
	mux.HandleFunc("POST /v1/telemetry/record", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken, s.cfg.AllowInsecureNoAuth) {
			return
		}
		var req recordTelemetryReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		s.Collector.RecordExecution(r.Context(), req.AliasURI, req.ToolName, req.ContentHash, req.IsCandidate, req.Input, req.Result)
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "recorded"})
	})
	return mux
}

func (s *TelemetryService) Close(_ context.Context) error {
	if s.stopReg != nil {
		s.stopReg()
	}
	if s.cfg.Bus == nil {
		if closer, ok := s.Bus.(io.Closer); ok {
			return closer.Close()
		}
	}
	return nil
}

// WorkerServiceConfig 配置独立 Darwin Worker 微服务。
type WorkerServiceConfig struct {
	ComponentServiceConfig
	LLMProvider string
	LLMModel    string
	LLMBaseURL  string
	MaxAttempts int
}

// WorkerService 运行独立的 Darwin 有界自愈 Worker 微服务。
type WorkerService struct {
	cfg      WorkerServiceConfig
	Store    *RemoteStore
	Bus      events.EventBus
	Provider darwin.LLMProvider
	Worker   *darwin.Worker
	stopReg  func()
}

func NewWorkerService(cfg WorkerServiceConfig) (*WorkerService, error) {
	st := NewRemoteStore(cfg.TargetCore, cfg.InternalToken, cfg.HTTPClient)
	bus, rbus, err := initComponentBus(cfg.ComponentServiceConfig, "worker", nil)
	if err != nil {
		return nil, err
	}
	provName := strings.TrimSpace(cfg.LLMProvider)
	if provName == "" {
		provName = "deterministic_local"
	}
	prov, err := darwin.NewLLMProvider(darwin.HTTPProviderConfig{
		Provider: provName,
		Model:    cfg.LLMModel,
		BaseURL:  cfg.LLMBaseURL,
	})
	if err != nil {
		if rbus != nil {
			_ = rbus.Close()
		}
		return nil, err
	}
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	rt.RegisterSubscriptions(bus)
	dw := darwin.NewWorker(prov, st, led, rt, bus)
	dw.SetMaxAttempts(cfg.MaxAttempts)
	dw.RegisterSubscriptions(bus)
	stopReg, err := startWebhookSubscriptionLoop(rbus, cfg.AdvertiseURL, []string{
		cloudevents.EventTelemetrySLABreached,
		cloudevents.EventArtifactAuditRejected,
		cloudevents.EventArtifactTestFailed,
		cloudevents.EventRoutePromoted,
		cloudevents.EventRouteBound,
		cloudevents.EventRouteRolledBack,
	}, true)
	if err != nil {
		_ = rbus.Close()
		return nil, err
	}
	return &WorkerService{cfg: cfg, Store: st, Bus: bus, Provider: prov, Worker: dw, stopReg: stopReg}, nil
}

func (s *WorkerService) Handler() http.Handler {
	return componentMux("worker", s.Bus, s.cfg.ComponentServiceConfig)
}

func (s *WorkerService) Close(_ context.Context) error {
	if s.stopReg != nil {
		s.stopReg()
	}
	if s.cfg.Bus == nil {
		if closer, ok := s.Bus.(io.Closer); ok {
			return closer.Close()
		}
	}
	return nil
}

func startWebhookSubscriptionLoop(rbus *RemoteEventBus, advertiseURL string, eventTypes []string, requireAdvertise bool) (func(), error) {
	if rbus == nil {
		return nil, nil
	}
	if strings.TrimSpace(advertiseURL) == "" {
		if requireAdvertise {
			return nil, errors.New("advertise-url is required for webhook event subscription")
		}
		return nil, nil
	}
	if err := rbus.RegisterWithCore(context.Background(), eventTypes); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
				_ = rbus.RegisterWithCore(rCtx, eventTypes)
				rCancel()
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}, nil
}

func initComponentBus(cfg ComponentServiceConfig, role string, _ []string) (events.EventBus, *RemoteEventBus, error) {
	if cfg.Bus != nil {
		return cfg.Bus, nil, nil
	}
	nodeID := cfg.NodeID
	if nodeID == "" {
		nodeID = role
	}
	rbus, err := NewRemoteEventBusWithOptions(cfg.TargetCore, cfg.AdvertiseURL, cfg.InternalToken, cfg.WebhookSecret, nodeID, !cfg.AllowInsecureNoAuth && strings.TrimSpace(cfg.WebhookSecret) != "", true, cfg.HTTPClient)
	if err != nil {
		return nil, nil, err
	}
	return rbus, rbus, nil
}

func componentMux(component string, bus events.EventBus, cfg ComponentServiceConfig) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "component": component})
	})
	if rbus, ok := bus.(*RemoteEventBus); ok {
		mux.HandleFunc("POST /v1/events/ingest", func(w http.ResponseWriter, r *http.Request) {
			if strings.TrimSpace(cfg.WebhookSecret) == "" && !authorizeBearer(w, r, cfg.InternalToken, cfg.AllowInsecureNoAuth) {
				return
			}
			rbus.InboundHandler().ServeHTTP(w, r)
		})
	} else if wb, ok := bus.(*events.WebhookBus); ok {
		mux.HandleFunc("POST /v1/events/ingest", func(w http.ResponseWriter, r *http.Request) {
			if strings.TrimSpace(cfg.WebhookSecret) == "" && !authorizeBearer(w, r, cfg.InternalToken, cfg.AllowInsecureNoAuth) {
				return
			}
			wb.ServeHTTP(w, r)
		})
	}
	return mux
}

const maxOutboxClaimTTLMS int64 = 300000

func decodeInternalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxInternalBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return false
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unexpected trailing JSON payload"})
		return false
	}
	return true
}
