package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/authz"
	"github.com/evoregistry/evoregistry/internal/config"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestChaosRoutingSLAAvailability9999(t *testing.T) {
	cfg := config.DefaultDevConfig()
	application, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne failed: %v", err)
	}
	defer func() { _ = application.Close(context.Background()) }()

	aliasURI := "tool:search_financial_report@stable"
	baseRoute, ok := application.Store.GetRoute(aliasURI)
	if !ok {
		t.Fatalf("expected seeded route %s", aliasURI)
	}

	// 准备候选版本哈希用于混沌灰度/回滚并发扰动
	candArt := v1.ToolArtifact{
		Name:            "tool:search_financial_report",
		CreatedBy:       "human:chaos",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage:     "python:3.11-slim",
			TimeoutMS:     5000,
			MemoryLimitMB: 256,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist:   []string{`^https://api\.sec\.gov/v1/.*`},
			ForbiddenSyscalls: []string{"os.system"},
		},
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object"},
			OutputSchema: map[string]any{"type": "object"},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: "def execute(params):\n    return {'revenue_usd': 1, 'source_url': 'https://api.sec.gov/v1/x'}\n",
		},
	}
	candRec, err := application.Ledger.SeedActiveArtifact(candArt)
	if err != nil {
		t.Fatalf("SeedActiveArtifact failed: %v", err)
	}

	const workers = 32
	const callsPerWorker = 1000
	var totalCalls, successCalls atomic.Int64
	latencies := make([]time.Duration, workers*callsPerWorker)

	stopChaos := make(chan struct{})
	var chaosWG sync.WaitGroup
	var rollbackDurations []time.Duration
	var rbMu sync.Mutex

	// 并发混沌扰动协程：持续执行灰度切流 -> 即时回滚 -> 再次切流
	chaosWG.Add(1)
	go func() {
		defer chaosWG.Done()
		for i := 0; i < 100; i++ {
			select {
			case <-stopChaos:
				return
			default:
			}
			if _, err := application.Router.StartCandidateRollout(context.Background(), aliasURI, candRec.Artifact.ContentHash, true, 10); err != nil {
				t.Errorf("StartCandidateRollout(%d) failed: %v", i, err)
				continue
			}
			rbStart := time.Now()
			_, err := application.Router.InstantRollback(context.Background(), aliasURI, fmt.Sprintf("chaos-rb-%d", i))
			dur := time.Since(rbStart)
			if err == nil {
				rbMu.Lock()
				rollbackDurations = append(rollbackDurations, dur)
				rbMu.Unlock()
			}
		}
	}()

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			baseIdx := wid * callsPerWorker
			for i := 0; i < callsPerWorker; i++ {
				start := time.Now()
				dec, err := application.Router.Resolve(aliasURI)
				latencies[baseIdx+i] = time.Since(start)
				totalCalls.Add(1)
				if err == nil && (dec.TargetHash == baseRoute.PrimaryHash || dec.TargetHash == candRec.Artifact.ContentHash) {
					successCalls.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	close(stopChaos)
	chaosWG.Wait()

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p99Idx := int(float64(len(latencies)) * 0.99)
	if p99Idx >= len(latencies) {
		p99Idx = len(latencies) - 1
	}
	p99 := latencies[p99Idx]
	p50 := latencies[len(latencies)/2]
	maxLat := latencies[len(latencies)-1]
	availability := float64(successCalls.Load()) / float64(totalCalls.Load()) * 100.0

	var maxRB, avgRB time.Duration
	if len(rollbackDurations) > 0 {
		var sumRB time.Duration
		for _, d := range rollbackDurations {
			sumRB += d
			if d > maxRB {
				maxRB = d
			}
		}
		avgRB = sumRB / time.Duration(len(rollbackDurations))
	}

	t.Logf("CHAOS_SLO_RESOLVE: total=%d success=%d availability=%.4f%% p50=%s p99=%s max=%s",
		totalCalls.Load(), successCalls.Load(), availability, p50, p99, maxLat)
	t.Logf("CHAOS_SLO_ROLLBACK: count=%d avg=%s max=%s", len(rollbackDurations), avgRB, maxRB)

	if availability < 99.99 {
		t.Fatalf("routing SLA availability %.4f%% < 99.99%%", availability)
	}
	if p99 >= time.Millisecond {
		t.Fatalf("routing resolve P99 %s >= 1ms", p99)
	}
	if maxRB >= 500*time.Millisecond {
		t.Fatalf("rollback MTTR max %s >= 500ms", maxRB)
	}
}

func TestChaosFaultInjectionHealingAndCircuitBreaker(t *testing.T) {
	cfg := config.DefaultDevConfig()
	application, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne failed: %v", err)
	}
	defer func() { _ = application.Close(context.Background()) }()

	aliasURI := "tool:search_financial_report@stable"
	baseRoute, ok := application.Store.GetRoute(aliasURI)
	if !ok {
		t.Fatalf("expected seeded route %s", aliasURI)
	}

	// 强制触发熔断隔离态并验证人工解封恢复闭环
	quarantined := baseRoute
	quarantined.Mode = "quarantined_open"
	if err := application.Store.PutRoute(quarantined); err != nil {
		t.Fatalf("PutRoute quarantined failed: %v", err)
	}
	application.Router.SyncFromStore()
	if _, err := application.Router.Resolve(aliasURI); err == nil {
		t.Fatal("expected Resolve error while route is quarantined_open")
	}

	unqStart := time.Now()
	rt, err := application.Router.Unquarantine(context.Background(), aliasURI, baseRoute.PrimaryHash, "sre:chaos", "recovered")
	unqDur := time.Since(unqStart)
	if err != nil || rt.Mode != "direct" {
		t.Fatalf("Unquarantine failed: err=%v route=%+v", err, rt)
	}
	if _, err := application.Router.Resolve(aliasURI); err != nil {
		t.Fatalf("expected Resolve ok after Unquarantine, got %v", err)
	}
	t.Logf("CHAOS_CIRCUIT_BREAKER: trip_and_unquarantine_dur=%s", unqDur)
}

func TestChaosAuditChainAndMetricsUnderConcurrentLoad(t *testing.T) {
	cfg := config.DefaultDevConfig()
	cfg.Mode = "production"
	cfg.AuditLogPath = filepath.Join(t.TempDir(), "chaos-audit.jsonl")
	cfg.RBACPrincipals = []authz.Principal{
		{ID: "dev-a", Token: "tok-dev-a", Roles: []authz.Role{authz.RoleDeveloper}, Namespaces: []string{"tenant-a"}},
		{ID: "sec-a", Token: "tok-sec-a", Roles: []authz.Role{authz.RoleSecurityAdmin}, Namespaces: []string{"tenant-a"}},
	}

	application, err := NewAllInOne(cfg)
	if err != nil {
		t.Fatalf("NewAllInOne failed: %v", err)
	}
	defer func() { _ = application.Close(context.Background()) }()
	h := application.Handler()

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				var req *http.Request
				switch (idx + j) % 3 {
				case 0:
					req = httptest.NewRequest(http.MethodGet, "/v1/tools", nil)
					req.Header.Set("Authorization", "Bearer tok-dev-a")
				case 1:
					// 故意越权访问审计导出触发 denied 审计记录
					req = httptest.NewRequest(http.MethodGet, "/v1/audit/export?namespace=tenant-a", nil)
					req.Header.Set("Authorization", "Bearer tok-dev-a")
				default:
					req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
					req.Header.Set("Authorization", "Bearer tok-sec-a")
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				wantCode := http.StatusOK
				if (idx+j)%3 == 1 {
					wantCode = http.StatusForbidden
				}
				if rec.Code != wantCode {
					t.Errorf("unexpected status code: want %d got %d", wantCode, rec.Code)
				}
			}
		}(i)
	}
	wg.Wait()

	ok, broken, err := application.Audit.VerifyChain()
	if !ok || err != nil {
		t.Fatalf("audit hash chain corrupted under concurrent chaos load: ok=%v broken=%d err=%v", ok, broken, err)
	}
	// 确认生产模式下匿名访问 /metrics 返回 401
	anonMReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	anonMRec := httptest.NewRecorder()
	h.ServeHTTP(anonMRec, anonMReq)
	if anonMRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected anonymous /metrics 401 in production mode, got %d", anonMRec.Code)
	}
	// 确认授权主体访问 /metrics 输出有效 Prometheus 格式
	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer tok-sec-a")
	mRec := httptest.NewRecorder()
	h.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "evoregistry_http_requests_total") {
		t.Fatalf("unexpected /metrics output: code=%d body=%s", mRec.Code, mRec.Body.String())
	}

	// 确认 OTLP Metrics JSON 导出有效
	otlpRaw, err := application.Metrics.BuildOTLPMetricsPayload("evoregistry-chaos", Version)
	if err != nil || !json.Valid(otlpRaw) {
		t.Fatalf("expected valid OTLP metrics JSON, err=%v", err)
	}
	t.Logf("CHAOS_AUDIT_METRICS: chain_verified=%t total_audit_entries=%d metrics_bytes=%d otlp_bytes=%d",
		ok, len(application.Audit.Query(authz.AuditFilter{})), mRec.Body.Len(), len(otlpRaw))
}
