package alias

import (
	"context"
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
