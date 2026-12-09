package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	Config        config.Config
	InternalToken string
	WebhookSecret string
	RuntimeURL    string
	TelemetryURL  string
	SeedDemo      bool
	Store         store.Store
	Bus           events.EventBus
	HTTPClient    *http.Client
}

// CoreService 承载控制面账本、路由、Outbox、MCP 网关与内部 RPC 服务端。
type CoreService struct {
	cfg    CoreServiceConfig
	Store  store.Store
	Bus    events.EventBus
	Ledger *ledger.Service
	Relay  *ledger.OutboxRelay
	Router *alias.Router
	Policy *policy.Engine
	MCP    *mcp.Server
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

	bus := cfg.Bus
	if bus == nil {
		secret := cfg.WebhookSecret
		if secret == "" {
			secret = cfg.Config.EventBusWebhookSecret
		}
		bus, err = events.NewWebhookBus(events.WebhookConfig{
			NodeID:        "core-" + cfg.Config.NodeID,
			SigningSecret: secret,
			HTTPClient:    cfg.HTTPClient,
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
	pol.RegisterSubscriptions(bus)
	mcpSrv := mcp.NewServer(st, rt, exec, tel)
	mcpSrv.RegisterSubscriptions(bus)

	relay := ledger.NewOutboxRelay(st, bus, cfg.Config.Outbox)
	svc := &CoreService{
		cfg:    cfg,
		Store:  st,
		Bus:    bus,
		Ledger: led,
		Relay:  relay,
		Router: rt,
		Policy: pol,
		MCP:    mcpSrv,
	}

	if cfg.SeedDemo && len(st.ListArtifacts()) == 0 {
		if err := svc.seedDefaultDemoTool(); err != nil {
			_ = svc.Close(context.Background())
			return nil, err
		}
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

	// 公开控制面与 MCP 端点
	mux.HandleFunc("GET /v1/tools", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"artifacts": s.Ledger.ListArtifacts()})
	})
	mux.HandleFunc("GET /v1/routes", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"routes": s.Router.ListRoutes()})
	})
	mux.HandleFunc("GET /v1/incidents", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"snapshots":      s.Store.ListSnapshots(),
			"evolution_runs": s.Store.ListEvolutionRuns(),
			"policy_logs":    s.Policy.Logs(),
		})
	})
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"events": s.Bus.RecentEvents(50)})
	})
	mux.Handle("/mcp", s.MCP)
	mux.HandleFunc("GET /mcp/sse", s.MCP.ServeLegacySSE)

	if wb, ok := s.Bus.(*events.WebhookBus); ok {
		mux.HandleFunc("POST /v1/events/ingest", func(w http.ResponseWriter, r *http.Request) {
			if s.cfg.WebhookSecret == "" && !authorizeBearer(w, r, s.cfg.InternalToken) {
				return
			}
			wb.ServeHTTP(w, r)
		})
	}

	// 内部控制面 Store RPC
	mux.HandleFunc("POST /v1/internal/store/artifacts", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		var req putArtifactReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		if err := s.Store.PutArtifact(req.Record, req.Outbox); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/internal/store/artifacts", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"artifacts": s.Store.ListArtifacts()})
	})
	mux.HandleFunc("GET /v1/internal/store/artifacts/{hash}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		var req updateArtifactStateReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		rec, err := s.Store.UpdateArtifactState(r.PathValue("hash"), req.To, req.Att, req.Outbox)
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"attestations": s.Store.ListAttestations(r.PathValue("hash"))})
	})

	mux.HandleFunc("PUT /v1/internal/store/routes", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
	mux.HandleFunc("GET /v1/internal/store/routes", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"routes": s.Store.ListRoutes()})
	})
	mux.HandleFunc("GET /v1/internal/store/routes/by-uri", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"snapshots": s.Store.ListSnapshots()})
	})
	mux.HandleFunc("GET /v1/internal/store/snapshots/latest", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
	mux.HandleFunc("GET /v1/internal/store/evolution-runs", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"evolution_runs": s.Store.ListEvolutionRuns()})
	})
	mux.HandleFunc("GET /v1/internal/store/evolution-runs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"skills": s.Store.ListSkills()})
	})
	mux.HandleFunc("GET /v1/internal/store/skills/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"records": s.Store.ListOutbox()})
	})
	mux.HandleFunc("GET /v1/internal/store/outbox/pending", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		now := time.Now().UTC()
		if raw := r.URL.Query().Get("now"); raw != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
				now = parsed.UTC()
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"records": s.Store.ListPendingOutbox(now)})
	})
	mux.HandleFunc("GET /v1/internal/store/outbox/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		var req outboxClaimReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		claimed := s.Store.TryClaimOutbox(r.PathValue("id"), time.Duration(req.TTLMS)*time.Millisecond)
		writeJSON(w, http.StatusOK, map[string]any{"claimed": claimed})
	})
	mux.HandleFunc("POST /v1/internal/store/outbox/{id}/release", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		s.Store.ReleaseOutboxClaim(r.PathValue("id"))
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/internal/store/outbox/{id}/dispatched", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		if err := s.Store.MarkOutboxDispatched(r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/internal/store/outbox/{id}/fail", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		var req outboxFailureReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		rec, err := s.Store.RecordOutboxFailure(r.PathValue("id"), req.LastError, req.NextAttempt, req.MaxRetries)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})
	mux.HandleFunc("POST /v1/internal/store/outbox/{id}/requeue", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
	mux.HandleFunc("POST /v1/internal/events/publish", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
		if err := wb.AddEndpoint(events.WebhookEndpoint{
			URL:        req.URL,
			EventTypes: req.EventTypes,
			Secret:     s.cfg.WebhookSecret,
			Timeout:    15 * time.Second,
			MaxRetries: 2,
		}); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "subscribed", "url": req.URL})
	})

	return mux
}

// RuntimeServiceConfig 配置独立的数据面 Runtime 执行池微服务。
type RuntimeServiceConfig struct {
	ExecutorMode     string
	ContainerEngine  string
	ContainerNetwork string
	ProxyHost        string
	EgressProxyAddr  string
	InternalToken    string
	CustomExecutor   runtime.ToolExecutor // 可选注入自定义执行器（便于测试或扩展）
}

// RuntimeService 承载工具沙盒/生产执行与透明 Egress 代理。
type RuntimeService struct {
	cfg         RuntimeServiceConfig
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
	if mode == "subprocess" || mode == "container" {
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
			exec = runtime.NewSubprocessExecutor(runtime.SubprocessConfig{Egress: hook})
		case "container":
			exec = runtime.NewContainerExecutor(runtime.ContainerConfig{
				Engine:      cfg.ContainerEngine,
				NetworkName: cfg.ContainerNetwork,
				ProxyHost:   cfg.ProxyHost,
				Egress:      hook,
			})
		default:
			if proxy != nil {
				_ = proxy.Close(context.Background())
			}
			return nil, fmt.Errorf("unsupported executor mode %q", cfg.ExecutorMode)
		}
	}

	return &RuntimeService{
		cfg:         cfg,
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
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
			return
		}
		var req executeToolReq
		if !decodeInternalJSON(w, r, &req) {
			return
		}
		res := s.Executor.Execute(r.Context(), req.Artifact, req.Input)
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
	TargetCore    string
	AdvertiseURL  string // 完整入站回调 URL（如 http://gateway:8080/v1/events/ingest）
	InternalToken string
	WebhookSecret string
	NodeID        string
	HTTPClient    *http.Client
	Bus           events.EventBus // 可选直接注入 NATSBus 等
}

// GatewayService 运行独立的双锁安全审计网关微服务。
type GatewayService struct {
	cfg     ComponentServiceConfig
	Store   *RemoteStore
	Bus     events.EventBus
	Gateway *gateway.SecurityGateway
}

func NewGatewayService(cfg ComponentServiceConfig) (*GatewayService, error) {
	st := NewRemoteStore(cfg.TargetCore, cfg.InternalToken, cfg.HTTPClient)
	bus, rbus, err := initComponentBus(cfg, "gateway", []string{cloudevents.EventArtifactDraftCreated})
	if err != nil {
		return nil, err
	}
	led := ledger.NewService(st, bus)
	gw := gateway.NewSecurityGateway(st, led)
	gw.RegisterSubscriptions(bus)
	if rbus != nil && cfg.AdvertiseURL != "" {
		if err := rbus.RegisterWithCore(context.Background(), []string{cloudevents.EventArtifactDraftCreated}); err != nil {
			_ = rbus.Close()
			return nil, err
		}
	}
	return &GatewayService{cfg: cfg, Store: st, Bus: bus, Gateway: gw}, nil
}

func (s *GatewayService) Handler() http.Handler {
	return componentMux("gateway", s.Bus)
}

func (s *GatewayService) Close(_ context.Context) error {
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
	DriverName string // mock | subprocess | container
	CustomExec runtime.ToolExecutor
}

// SandboxService 运行独立的崩溃流量回放沙盒微服务。
type SandboxService struct {
	cfg         SandboxServiceConfig
	Store       *RemoteStore
	Bus         events.EventBus
	LocalRunner *runtime.LocalRunner
	Runner      *sandbox.Runner
}

func NewSandboxService(cfg SandboxServiceConfig) (*SandboxService, error) {
	st := NewRemoteStore(cfg.TargetCore, cfg.InternalToken, cfg.HTTPClient)
	bus, rbus, err := initComponentBus(cfg.ComponentServiceConfig, "sandbox", []string{cloudevents.EventArtifactAuditPassed})
	if err != nil {
		return nil, err
	}
	localRunner := runtime.NewLocalRunner()
	var sbDriver sandbox.SandboxDriver
	if cfg.CustomExec != nil {
		sbDriver = sandbox.NewLocalDriverWithName(cfg.CustomExec, "custom-sandbox")
	} else {
		switch strings.ToLower(strings.TrimSpace(cfg.DriverName)) {
		case "", "mock":
			sbDriver = sandbox.NewLocalDriverWithName(localRunner, "tier0-local-mock")
		case "subprocess", "local_subprocess":
			sbDriver = sandbox.NewLocalDriverWithName(runtime.NewSubprocessExecutor(runtime.SubprocessConfig{}).WithReplayVCR(true), "tier0-local-subprocess")
		case "container":
			sbDriver = sandbox.NewContainerDriver(runtime.NewContainerExecutor(runtime.ContainerConfig{}))
		default:
			if rbus != nil {
				_ = rbus.Close()
			}
			return nil, fmt.Errorf("unsupported sandbox driver %q", cfg.DriverName)
		}
	}
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	runner := sandbox.NewRunner(sbDriver, st, led, rt)
	runner.RegisterSubscriptions(bus)
	if rbus != nil && cfg.AdvertiseURL != "" {
		if err := rbus.RegisterWithCore(context.Background(), []string{cloudevents.EventArtifactAuditPassed}); err != nil {
			_ = rbus.Close()
			return nil, err
		}
	}
	return &SandboxService{cfg: cfg, Store: st, Bus: bus, LocalRunner: localRunner, Runner: runner}, nil
}

func (s *SandboxService) Handler() http.Handler {
	return componentMux("sandbox", s.Bus)
}

func (s *SandboxService) Close(_ context.Context) error {
	if s.cfg.Bus == nil {
		if closer, ok := s.Bus.(io.Closer); ok {
			return closer.Close()
		}
	}
	return nil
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
	if rbus != nil && cfg.AdvertiseURL != "" {
		if err := rbus.RegisterWithCore(context.Background(), []string{
			cloudevents.EventRouteBound,
			cloudevents.EventRoutePromoted,
			cloudevents.EventRouteRolledBack,
		}); err != nil {
			_ = rbus.Close()
			return nil, err
		}
	}
	col := telemetry.NewCollector(cfg.TelemetryConfig, st, led, rt, bus)
	return &TelemetryService{cfg: cfg, Store: st, Bus: bus, Collector: col}, nil
}

func (s *TelemetryService) Handler() http.Handler {
	mux := componentMux("telemetry", s.Bus)
	mux.HandleFunc("POST /v1/telemetry/record", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeBearer(w, r, s.cfg.InternalToken) {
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
}

// WorkerService 运行独立的 Darwin 有界自愈 Worker 微服务。
type WorkerService struct {
	cfg      WorkerServiceConfig
	Store    *RemoteStore
	Bus      events.EventBus
	Provider darwin.LLMProvider
	Worker   *darwin.Worker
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
	dw := darwin.NewWorker(prov, st, led, rt, bus)
	dw.RegisterSubscriptions(bus)
	if rbus != nil && cfg.AdvertiseURL != "" {
		if err := rbus.RegisterWithCore(context.Background(), []string{
			cloudevents.EventTelemetrySLABreached,
			cloudevents.EventArtifactAuditRejected,
			cloudevents.EventArtifactTestFailed,
			cloudevents.EventRoutePromoted,
		}); err != nil {
			_ = rbus.Close()
			return nil, err
		}
	}
	return &WorkerService{cfg: cfg, Store: st, Bus: bus, Provider: prov, Worker: dw}, nil
}

func (s *WorkerService) Handler() http.Handler {
	return componentMux("worker", s.Bus)
}

func (s *WorkerService) Close(_ context.Context) error {
	if s.cfg.Bus == nil {
		if closer, ok := s.Bus.(io.Closer); ok {
			return closer.Close()
		}
	}
	return nil
}

func initComponentBus(cfg ComponentServiceConfig, role string, _ []string) (events.EventBus, *RemoteEventBus, error) {
	if cfg.Bus != nil {
		return cfg.Bus, nil, nil
	}
	nodeID := cfg.NodeID
	if nodeID == "" {
		nodeID = role
	}
	rbus, err := NewRemoteEventBus(cfg.TargetCore, cfg.AdvertiseURL, cfg.InternalToken, cfg.WebhookSecret, nodeID, cfg.HTTPClient)
	if err != nil {
		return nil, nil, err
	}
	return rbus, rbus, nil
}

func componentMux(component string, bus events.EventBus) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "component": component})
	})
	if rbus, ok := bus.(*RemoteEventBus); ok {
		mux.Handle("POST /v1/events/ingest", rbus.InboundHandler())
	} else if wb, ok := bus.(*events.WebhookBus); ok {
		mux.Handle("POST /v1/events/ingest", wb)
	}
	return mux
}

func decodeInternalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxInternalBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return false
	}
	return true
}
