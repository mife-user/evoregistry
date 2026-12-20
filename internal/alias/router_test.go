package alias

import (
	"context"
	"errors"
	"testing"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestRouterStrategiesAndRollback(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(50)
	rt := NewRouter(st, bus)
	ctx := context.Background()

	aliasURI := "tool:search_financial_report@stable"
	if _, err := rt.BindDirect(aliasURI, "tool:search_financial_report", "sha256:v1", v1.SideEffectReadOnly); err != nil {
		t.Fatal(err)
	}

	// 1. 主版本健康 + read_only -> 自动开启 5% 异步影子镜像
	route, err := rt.StartCandidateRollout(ctx, aliasURI, "sha256:v2", true, 5)
	if err != nil {
		t.Fatal(err)
	}
	if route.Mode != string(model.RouteModeShadowMirror) {
		t.Fatalf("expected shadow_mirror, got %s", route.Mode)
	}
	decHit, err := rt.ResolveWithBucket(aliasURI, 3)
	if err != nil || decHit.TargetHash != "sha256:v1" || decHit.MirrorHash != "sha256:v2" {
		t.Fatalf("expected primary v1 with mirror v2 on bucket 3, got %+v err=%v", decHit, err)
	}
	decMiss, err := rt.ResolveWithBucket(aliasURI, 50)
	if err != nil || decMiss.MirrorHash != "" {
		t.Fatalf("expected no mirror on bucket 50, got %+v", decMiss)
	}

	// 2. 毫秒级回滚灰度 -> 100% 切回 v1 direct
	rolled, err := rt.InstantRollback(ctx, aliasURI, "candidate latency spike")
	if err != nil || rolled.Mode != string(model.RouteModeDirect) || rolled.CandidateHash != "" {
		t.Fatalf("expected clean rollback to direct v1, got %+v err=%v", rolled, err)
	}

	// 3. 主版本已坏死且无 fallback -> 自动进入 probation (100% 切入候选版立即止血)
	prob, err := rt.StartCandidateRollout(ctx, aliasURI, "sha256:v2fix", false, 5)
	if err != nil {
		t.Fatal(err)
	}
	if prob.Mode != string(model.RouteModeProbation) {
		t.Fatalf("expected probation mode for dead primary with no fallback, got %s", prob.Mode)
	}
	decProb, err := rt.ResolveWithBucket(aliasURI, 88)
	if err != nil || decProb.TargetHash != "sha256:v2fix" || !decProb.IsCandidate {
		t.Fatalf("expected 100%% traffic routed to probation candidate, got %+v err=%v", decProb, err)
	}

	// 4. 观察期通过 -> 原子晋升为 @stable，旧版记入 fallback_hash
	promoted, err := rt.PromoteCandidate(ctx, aliasURI)
	if err != nil {
		t.Fatal(err)
	}
	if promoted.PrimaryHash != "sha256:v2fix" || promoted.FallbackHash != "sha256:v1" || promoted.Mode != string(model.RouteModeDirect) {
		t.Fatalf("unexpected promoted route: %+v", promoted)
	}
}

type failingRouteListStore struct {
	store.Store
}

func (f failingRouteListStore) ListRoutesErr() ([]v1.AliasRoute, error) {
	return nil, errors.New("backend unavailable")
}

func (f failingRouteListStore) GetRouteErr(aliasURI string) (v1.AliasRoute, bool, error) {
	return v1.AliasRoute{}, false, errors.New("backend unavailable")
}

func TestRouterColdStartSafetyAndOutboxCAS(t *testing.T) {
	base, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	// 1. 冷启动 ListRoutesErr 失败不得 Panic
	cold := NewRouter(failingRouteListStore{Store: base}, nil)
	if _, err := cold.Resolve("tool:none@stable"); err == nil {
		t.Fatal("expected error resolving unknown route on cold start")
	}
	if _, ok := cold.FindAliasByTool("tool:none"); ok {
		t.Fatal("expected FindAliasByTool false on empty cold snapshot")
	}

	// 2. 路由变更写入原子 Outbox 记录并递增 Version
	bus := events.NewMemoryBus(50)
	rt := NewRouter(base, bus)
	r1, err := rt.BindDirect("tool:cas@stable", "tool:cas", "sha256:h1", v1.SideEffectReadOnly)
	if err != nil || r1.Version != 1 {
		t.Fatalf("expected BindDirect version 1, got rt=%+v err=%v", r1, err)
	}
	if ob := base.ListOutbox(); len(ob) != 1 || ob[0].Status != store.OutboxStatusDispatched {
		t.Fatalf("expected 1 dispatched route outbox event, got %+v", ob)
	}
	r2, err := rt.StartCandidateRollout(context.Background(), "tool:cas@stable", "sha256:h2", true, 10)
	if err != nil || r2.Version != 2 {
		t.Fatalf("expected StartCandidateRollout version 2, got rt=%+v err=%v", r2, err)
	}
	// 模拟另一副本绕过 rt 提前递增版本后，直接验证 Store CAS 返回 ErrRouteConflict
	if _, err := base.PutRouteCAS(1, r1, nil, "", 0); !errors.Is(err, store.ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict on stale version 1, got %v", err)
	}
}

func TestRouterCoverageUnquarantineDeletePolicyAndSubscriptions(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(64)
	rt := NewRouter(st, bus)
	rt.RegisterSubscriptions(bus)
	ctx := context.Background()

	// Seed two active artifacts for tool:cov and one for tool:other
	seedArt := func(name, hash string) {
		_ = st.PutArtifact(store.ArtifactRecord{
			Artifact: v1.ToolArtifact{
				Name:            name,
				ContentHash:     hash,
				ActorRole:       v1.ActorHuman,
				SideEffectLevel: v1.SideEffectReadOnly,
			},
			State: model.ArtifactActive,
		}, nil)
	}
	seedArt("tool:cov", "sha256:cov-v1")
	seedArt("tool:cov", "sha256:cov-v2")
	seedArt("tool:other", "sha256:other-v1")

	// BindDirect & ListRoutes
	if _, err := rt.BindDirect("tool:cov@stable", "tool:cov", "sha256:cov-v1", v1.SideEffectReadOnly); err != nil {
		t.Fatal(err)
	}
	if list := rt.ListRoutes(); len(list) != 1 {
		t.Fatalf("expected 1 route, got %d", len(list))
	}

	// InstantRollback with no prior fallback transitions to quarantined_open
	qRoute, err := rt.InstantRollback(ctx, "tool:cov@stable", "critical failure")
	if err != nil || qRoute.Mode != string(model.RouteModeQuarantinedOpen) {
		t.Fatalf("expected quarantined_open on rollback without fallback, got rt=%+v err=%v", qRoute, err)
	}
	if _, err := rt.Resolve("tool:cov@stable"); err == nil {
		t.Fatal("expected Resolve error on quarantined_open route")
	}

	// Unquarantine: reject cross-tool target hash, allow valid hash
	if _, err := rt.Unquarantine(ctx, "tool:cov@stable", "sha256:other-v1", "human:ops", "bad swap"); err == nil {
		t.Fatal("expected cross-tool unquarantine rejected")
	}
	uq, err := rt.Unquarantine(ctx, "tool:cov@stable", "sha256:cov-v2", "human:ops", "verified safe")
	if err != nil || uq.Mode != string(model.RouteModeDirect) || uq.PrimaryHash != "sha256:cov-v2" {
		t.Fatalf("expected unquarantined direct v2, got rt=%+v err=%v", uq, err)
	}
	if _, err := rt.Unquarantine(ctx, "tool:cov@stable", "sha256:cov-v2", "human:ops", "again"); err == nil {
		t.Fatal("expected unquarantine on non-quarantined route to fail")
	}

	// UpdateRoutePolicy: canary_split, shadow_mirror, direct, invalid
	cand := "sha256:cov-v1"
	pCan, err := rt.UpdateRoutePolicy(ctx, "tool:cov@stable", string(model.RouteModeCanarySplit), 25, &cand)
	if err != nil || pCan.Mode != string(model.RouteModeCanarySplit) || pCan.CanaryWeight != 25 {
		t.Fatalf("UpdateRoutePolicy canary failed: rt=%+v err=%v", pCan, err)
	}
	pShad, err := rt.UpdateRoutePolicy(ctx, "tool:cov@stable", string(model.RouteModeShadowMirror), 10, &cand)
	if err != nil || pShad.Mode != string(model.RouteModeShadowMirror) {
		t.Fatalf("UpdateRoutePolicy shadow failed: rt=%+v err=%v", pShad, err)
	}
	emptyCand := ""
	pDir, err := rt.UpdateRoutePolicy(ctx, "tool:cov@stable", string(model.RouteModeDirect), 0, &emptyCand)
	if err != nil || pDir.Mode != string(model.RouteModeDirect) || pDir.CandidateHash != "" {
		t.Fatalf("UpdateRoutePolicy direct failed: rt=%+v err=%v", pDir, err)
	}
	if _, err := rt.UpdateRoutePolicy(ctx, "tool:cov@stable", "bogus_mode", 0, nil); err == nil {
		t.Fatal("expected invalid route mode rejected")
	}
	if _, err := rt.UpdateRoutePolicy(ctx, "tool:missing@stable", string(model.RouteModeDirect), 0, nil); err == nil {
		t.Fatal("expected missing route rejected")
	}

	// DeleteRoute: existing & missing (idempotent)
	if err := rt.DeleteRoute(ctx, "tool:cov@stable"); err != nil {
		t.Fatalf("DeleteRoute failed: %v", err)
	}
	if err := rt.DeleteRoute(ctx, "tool:cov@stable"); err != nil {
		t.Fatalf("expected idempotent DeleteRoute on missing route to succeed, got %v", err)
	}
	if list := rt.ListRoutes(); len(list) != 0 {
		t.Fatalf("expected 0 routes after delete, got %d", len(list))
	}
}
