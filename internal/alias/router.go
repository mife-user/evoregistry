package alias

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

// RouteDecision 是读路径无锁解析后返回的执行决策。
type RouteDecision struct {
	AliasURI     string
	TargetHash   string
	MirrorHash   string // 仅在 shadow_mirror + read_only 模式下非空，用于后台异步镜像
	FallbackHash string
	Mode         model.RouteMode
	IsCandidate  bool
}

// Router 基于 atomic.Pointer 维护不可变路由快照，读路径零锁满足 P99 < 1ms 目标。
type Router struct {
	mu       sync.Mutex // 仅写路径持有，读路径完全无锁
	store    store.Store
	bus      events.EventBus
	snapshot atomic.Pointer[map[string]v1.AliasRoute]
	counter  atomic.Uint64
}

func NewRouter(st store.Store, bus events.EventBus) *Router {
	r := &Router{store: st, bus: bus}
	r.SyncFromStore()
	return r
}

type routeStoreWithErr interface {
	ListRoutesErr() ([]v1.AliasRoute, error)
	GetRouteErr(aliasURI string) (v1.AliasRoute, bool, error)
}

func (r *Router) getLatestRouteLocked(aliasURI string) (v1.AliasRoute, bool, error) {
	if rs, ok := r.store.(routeStoreWithErr); ok {
		return rs.GetRouteErr(aliasURI)
	}
	if rt, ok := r.store.GetRoute(aliasURI); ok {
		return rt, true, nil
	}
	m := *r.snapshot.Load()
	rt, ok := m[aliasURI]
	return rt, ok, nil
}

// SyncFromStore 从持久化存储全量重建不可变路由快照并原子替换，用于启动加载与多副本事件同步。
func (r *Router) SyncFromStore() {
	r.mu.Lock()
	defer r.mu.Unlock()
	var routes []v1.AliasRoute
	if rs, ok := r.store.(routeStoreWithErr); ok {
		var err error
		routes, err = rs.ListRoutesErr()
		if err != nil {
			return // 远程存储暂时不可达时保留既有健康快照，防止全量路由清空
		}
	} else {
		routes = r.store.ListRoutes()
	}
	initial := make(map[string]v1.AliasRoute, len(routes))
	for _, rt := range routes {
		initial[rt.AliasURI] = rt
	}
	r.snapshot.Store(&initial)
}

// RegisterSubscriptions 订阅跨副本路由变更事件，触发只读快照同步而不重复发布事件。
func (r *Router) RegisterSubscriptions(bus events.EventBus) {
	if bus == nil {
		return
	}
	syncHandler := func(_ context.Context, _ cloudevents.Event) error {
		r.SyncFromStore()
		return nil
	}
	bus.Subscribe(cloudevents.EventRouteBound, syncHandler)
	bus.Subscribe(cloudevents.EventRoutePromoted, syncHandler)
	bus.Subscribe(cloudevents.EventRouteRolledBack, syncHandler)
	bus.Subscribe(cloudevents.EventRouteUnquarantined, syncHandler)
}

func (r *Router) commitLocked(route v1.AliasRoute) error {
	route.UpdatedAt = time.Now().UTC()
	if err := r.store.PutRoute(route); err != nil {
		return err
	}
	oldMap := *r.snapshot.Load()
	newMap := make(map[string]v1.AliasRoute, len(oldMap)+1)
	for k, v := range oldMap {
		newMap[k] = v
	}
	newMap[route.AliasURI] = route
	r.snapshot.Store(&newMap)
	return nil
}

// BindDirect 直接绑定或初始化语义别名至 100% 主版本。
func (r *Router) BindDirect(aliasURI, toolName, primaryHash string, sideEffect v1.SideEffectLevel) (v1.AliasRoute, error) {
	r.mu.Lock()
	route := v1.AliasRoute{
		AliasURI:     aliasURI,
		ToolName:     toolName,
		PrimaryHash:  primaryHash,
		Mode:         string(model.RouteModeDirect),
		CanaryWeight: 0,
		SideEffect:   sideEffect,
	}
	err := r.commitLocked(route)
	r.mu.Unlock()
	if err != nil {
		return v1.AliasRoute{}, err
	}
	if r.bus != nil {
		_ = r.bus.Publish(context.Background(), cloudevents.NewEvent(
			cloudevents.EventRouteBound,
			"evoregistry://core/router",
			aliasURI,
			map[string]any{
				"alias_uri":    aliasURI,
				"tool_name":    toolName,
				"primary_hash": primaryHash,
				"mode":         route.Mode,
			},
		))
	}
	return route, nil
}

// Resolve 无锁解析语义别名，返回主目标与可选影子镜像目标。
func (r *Router) Resolve(aliasURI string) (RouteDecision, error) {
	bucket := r.counter.Add(1) % 100
	return r.ResolveWithBucket(aliasURI, bucket)
}

// ResolveWithBucket 允许单测传入确定性分桶值 [0, 99] 验证分流权重。
func (r *Router) ResolveWithBucket(aliasURI string, bucket uint64) (RouteDecision, error) {
	m := *r.snapshot.Load()
	rt, ok := m[aliasURI]
	if !ok {
		return RouteDecision{}, fmt.Errorf("alias %q not registered", aliasURI)
	}
	mode := model.RouteMode(rt.Mode)
	switch mode {
	case model.RouteModeQuarantinedOpen:
		return RouteDecision{}, fmt.Errorf("alias %q is quarantined (circuit open, manual takeover required)", aliasURI)
	case model.RouteModeProbation:
		// 紧急自愈观察晋升态：主版本已坏死且无 fallback，候选版 100% 接管止血并受极敏熔断监控
		target := rt.CandidateHash
		if target == "" {
			target = rt.PrimaryHash
		}
		return RouteDecision{
			AliasURI:     rt.AliasURI,
			TargetHash:   target,
			FallbackHash: rt.FallbackHash,
			Mode:         mode,
			IsCandidate:  true,
		}, nil
	case model.RouteModeShadowMirror:
		dec := RouteDecision{
			AliasURI:     rt.AliasURI,
			TargetHash:   rt.PrimaryHash,
			FallbackHash: rt.FallbackHash,
			Mode:         mode,
		}
		if rt.SideEffect == v1.SideEffectReadOnly && rt.CandidateHash != "" && int(bucket%100) < rt.CanaryWeight {
			dec.MirrorHash = rt.CandidateHash
		}
		return dec, nil
	case model.RouteModeCanarySplit:
		if rt.CandidateHash != "" && int(bucket%100) < rt.CanaryWeight {
			return RouteDecision{
				AliasURI:     rt.AliasURI,
				TargetHash:   rt.CandidateHash,
				FallbackHash: rt.PrimaryHash,
				Mode:         mode,
				IsCandidate:  true,
			}, nil
		}
		return RouteDecision{
			AliasURI:     rt.AliasURI,
			TargetHash:   rt.PrimaryHash,
			FallbackHash: rt.FallbackHash,
			Mode:         mode,
		}, nil
	default:
		return RouteDecision{
			AliasURI:     rt.AliasURI,
			TargetHash:   rt.PrimaryHash,
			FallbackHash: rt.FallbackHash,
			Mode:         model.RouteModeDirect,
		}, nil
	}
}

// StartCandidateRollout 根据主版本健康状态与副作用等级智能选择灰度/观察晋升策略，彻底消除 v3.1 的 95%/5% 坏死死锁。
func (r *Router) StartCandidateRollout(ctx context.Context, aliasURI, candidateHash string, primaryHealthy bool, weight int) (v1.AliasRoute, error) {
	if weight <= 0 || weight > 100 {
		weight = 5
	}
	r.mu.Lock()

	rt, ok, err := r.getLatestRouteLocked(aliasURI)
	if err != nil {
		r.mu.Unlock()
		return v1.AliasRoute{}, err
	}
	if !ok {
		r.mu.Unlock()
		return v1.AliasRoute{}, fmt.Errorf("alias %q not found", aliasURI)
	}

	oldPrimary := rt.PrimaryHash
	oldMode := rt.Mode
	rt.CandidateHash = candidateHash
	switch {
	case primaryHealthy:
		// 场景 A：主版本健康，只读工具使用零风险异步影子镜像，写工具使用金丝雀分流
		if rt.SideEffect == v1.SideEffectReadOnly {
			rt.Mode = string(model.RouteModeShadowMirror)
		} else {
			rt.Mode = string(model.RouteModeCanarySplit)
		}
		rt.CanaryWeight = weight
	case rt.FallbackHash != "" && rt.FallbackHash != rt.PrimaryHash:
		// 场景 B：主版本已降级，但存在健康历史 fallback -> 立即切回 fallback 保活，再对候选版执行 5% 灰度
		rt.PrimaryHash = rt.FallbackHash
		if rt.SideEffect == v1.SideEffectReadOnly {
			rt.Mode = string(model.RouteModeShadowMirror)
		} else {
			rt.Mode = string(model.RouteModeCanarySplit)
		}
		rt.CanaryWeight = weight
	default:
		// 场景 C：主版本已坏死且无任何健康 fallback -> 直接进入 probation 观察晋升态立即止血
		rt.Mode = string(model.RouteModeProbation)
		rt.CanaryWeight = 100
	}

	err = r.commitLocked(rt)
	r.mu.Unlock()
	if err != nil {
		return v1.AliasRoute{}, err
	}

	// 通知多副本路由与订阅端同步（无论是否切换主指针，均需广播最新候选路由状态）
	if r.bus != nil {
		_ = r.bus.Publish(ctx, cloudevents.NewEvent(
			cloudevents.EventRouteBound,
			"evoregistry://core/router",
			aliasURI,
			map[string]any{
				"alias_uri":    aliasURI,
				"tool_name":    rt.ToolName,
				"primary_hash": rt.PrimaryHash,
				"mode":         rt.Mode,
				"notify_mcp":   rt.PrimaryHash != oldPrimary || (rt.Mode == string(model.RouteModeProbation) && oldMode == string(model.RouteModeQuarantinedOpen)),
			},
		))
	}
	return rt, nil
}

// PromoteCandidate 将观察达标的候选哈希原子晋升为 100% PrimaryHash，旧版本记录为 FallbackHash。
func (r *Router) PromoteCandidate(ctx context.Context, aliasURI string) (v1.AliasRoute, error) {
	r.mu.Lock()
	rt, ok, err := r.getLatestRouteLocked(aliasURI)
	if err != nil {
		r.mu.Unlock()
		return v1.AliasRoute{}, err
	}
	if !ok {
		r.mu.Unlock()
		return v1.AliasRoute{}, fmt.Errorf("alias %q not found", aliasURI)
	}
	if rt.CandidateHash == "" {
		r.mu.Unlock()
		return v1.AliasRoute{}, errors.New("no candidate hash to promote")
	}
	oldPrimary := rt.PrimaryHash
	rt.FallbackHash = oldPrimary
	rt.PrimaryHash = rt.CandidateHash
	rt.CandidateHash = ""
	rt.Mode = string(model.RouteModeDirect)
	rt.CanaryWeight = 0
	err = r.commitLocked(rt)
	r.mu.Unlock()
	if err != nil {
		return v1.AliasRoute{}, err
	}

	if r.bus != nil {
		_ = r.bus.Publish(ctx, cloudevents.NewEvent(
			cloudevents.EventRoutePromoted,
			"evoregistry://core/router",
			aliasURI,
			map[string]any{
				"alias_uri":        aliasURI,
				"new_primary_hash": rt.PrimaryHash,
				"fallback_hash":    rt.FallbackHash,
				"mode":             rt.Mode,
			},
		))
	}
	return rt, nil
}

// InstantRollback 毫秒级熔断回滚：若有候选版正在灰度则清零回切主版；若处于无回退版秒崩则熔断打开转人工。
func (r *Router) InstantRollback(ctx context.Context, aliasURI, reason string) (v1.AliasRoute, error) {
	r.mu.Lock()
	rt, ok, err := r.getLatestRouteLocked(aliasURI)
	if err != nil {
		r.mu.Unlock()
		return v1.AliasRoute{}, err
	}
	if !ok {
		r.mu.Unlock()
		return v1.AliasRoute{}, fmt.Errorf("alias %q not found", aliasURI)
	}

	rolledBack := rt.CandidateHash
	switch model.RouteMode(rt.Mode) {
	case model.RouteModeShadowMirror, model.RouteModeCanarySplit:
		rt.CandidateHash = ""
		rt.CanaryWeight = 0
		rt.Mode = string(model.RouteModeDirect)
	case model.RouteModeProbation:
		rt.CandidateHash = ""
		rt.CanaryWeight = 0
		if rt.FallbackHash != "" {
			rt.PrimaryHash = rt.FallbackHash
			rt.Mode = string(model.RouteModeDirect)
		} else {
			rt.Mode = string(model.RouteModeQuarantinedOpen)
		}
	default:
		rolledBack = rt.PrimaryHash
		if rt.FallbackHash != "" && rt.FallbackHash != rt.PrimaryHash {
			rt.PrimaryHash = rt.FallbackHash
			rt.Mode = string(model.RouteModeDirect)
		} else {
			rt.Mode = string(model.RouteModeQuarantinedOpen)
		}
	}

	err = r.commitLocked(rt)
	r.mu.Unlock()
	if err != nil {
		return v1.AliasRoute{}, err
	}

	if r.bus != nil {
		_ = r.bus.Publish(ctx, cloudevents.NewEvent(
			cloudevents.EventRouteRolledBack,
			"evoregistry://core/router",
			aliasURI,
			map[string]any{
				"alias_uri":        aliasURI,
				"rolled_back_hash": rolledBack,
				"restored_hash":    rt.PrimaryHash,
				"mode":             rt.Mode,
				"reason":           reason,
			},
		))
	}
	return rt, nil
}

// ListRoutes 返回当前路由快照列表。
func (r *Router) ListRoutes() []v1.AliasRoute {
	return r.store.ListRoutes()
}

// Unquarantine 人工审批解封：将处于 quarantined_open 熔断状态的路由安全恢复为 direct 模式。
func (r *Router) Unquarantine(ctx context.Context, aliasURI, targetHash, approver, reason string) (v1.AliasRoute, error) {
	if strings.TrimSpace(aliasURI) == "" {
		return v1.AliasRoute{}, errors.New("alias_uri is required")
	}
	r.mu.Lock()
	rt, ok, err := r.getLatestRouteLocked(aliasURI)
	if err != nil {
		r.mu.Unlock()
		return v1.AliasRoute{}, err
	}
	if !ok {
		r.mu.Unlock()
		return v1.AliasRoute{}, fmt.Errorf("alias %q not found", aliasURI)
	}
	if rt.Mode != string(model.RouteModeQuarantinedOpen) {
		r.mu.Unlock()
		return v1.AliasRoute{}, fmt.Errorf("alias %q is in mode %q, not quarantined_open", aliasURI, rt.Mode)
	}
	if strings.TrimSpace(targetHash) == "" {
		targetHash = rt.PrimaryHash
	}
	artRec, exists := r.store.GetArtifact(targetHash)
	if !exists {
		r.mu.Unlock()
		return v1.AliasRoute{}, fmt.Errorf("target artifact %s not found", targetHash)
	}
	if artRec.State != model.ArtifactActive {
		r.mu.Unlock()
		return v1.AliasRoute{}, fmt.Errorf("target artifact %s is in state %s (must be active)", targetHash, artRec.State)
	}
	if artRec.Artifact.Name != rt.ToolName {
		r.mu.Unlock()
		return v1.AliasRoute{}, fmt.Errorf("target artifact %s belongs to %q, expected %q", targetHash, artRec.Artifact.Name, rt.ToolName)
	}

	rt.PrimaryHash = targetHash
	rt.CandidateHash = ""
	rt.Mode = string(model.RouteModeDirect)
	rt.CanaryWeight = 0
	if err := r.commitLocked(rt); err != nil {
		r.mu.Unlock()
		return v1.AliasRoute{}, err
	}
	r.mu.Unlock()

	if r.bus != nil {
		_ = r.bus.Publish(ctx, cloudevents.NewEvent(
			cloudevents.EventRouteUnquarantined,
			"evoregistry://core/router",
			aliasURI,
			map[string]any{
				"alias_uri":   aliasURI,
				"target_hash": targetHash,
				"approver":    approver,
				"reason":      reason,
				"mode":        rt.Mode,
			},
		))
	}
	return rt, nil
}

// DeleteRoute 原子删除语义别名路由并刷新无锁快照。
func (r *Router) DeleteRoute(ctx context.Context, aliasURI string) error {
	if strings.TrimSpace(aliasURI) == "" {
		return errors.New("alias_uri is required")
	}
	r.mu.Lock()
	if err := r.store.DeleteRoute(aliasURI); err != nil {
		r.mu.Unlock()
		return err
	}
	oldMap := *r.snapshot.Load()
	newMap := make(map[string]v1.AliasRoute, len(oldMap))
	for k, v := range oldMap {
		if k == aliasURI {
			continue
		}
		newMap[k] = v
	}
	r.snapshot.Store(&newMap)
	r.mu.Unlock()

	if r.bus != nil {
		_ = r.bus.Publish(ctx, cloudevents.NewEvent(
			cloudevents.EventRouteRolledBack,
			"evoregistry://core/router",
			aliasURI,
			map[string]any{
				"alias_uri": aliasURI,
				"deleted":   true,
			},
		))
	}
	return nil
}

// UpdateRoutePolicy 直接更新指定语义别名的路由模式、灰度权重及可选候选哈希。
// 当 candidateHashPtr 为 nil 时保留既有 candidate_hash；传入非空字符串时校验制品存在且归属同一工具。
func (r *Router) UpdateRoutePolicy(ctx context.Context, aliasURI, mode string, canaryWeight int, candidateHashPtr *string) (v1.AliasRoute, error) {
	if strings.TrimSpace(aliasURI) == "" {
		return v1.AliasRoute{}, errors.New("alias_uri is required")
	}
	switch model.RouteMode(mode) {
	case model.RouteModeDirect, model.RouteModeShadowMirror, model.RouteModeCanarySplit, model.RouteModeProbation, model.RouteModeQuarantinedOpen:
	default:
		return v1.AliasRoute{}, fmt.Errorf("unsupported route mode %q", mode)
	}
	if canaryWeight < 0 {
		canaryWeight = 0
	}
	if canaryWeight > 100 {
		canaryWeight = 100
	}

	r.mu.Lock()
	rt, ok, err := r.getLatestRouteLocked(aliasURI)
	if err != nil {
		r.mu.Unlock()
		return v1.AliasRoute{}, err
	}
	if !ok {
		r.mu.Unlock()
		return v1.AliasRoute{}, fmt.Errorf("alias %q not found", aliasURI)
	}
	if candidateHashPtr != nil {
		cand := strings.TrimSpace(*candidateHashPtr)
		if cand != "" {
			artRec, exists := r.store.GetArtifact(cand)
			if !exists {
				r.mu.Unlock()
				return v1.AliasRoute{}, fmt.Errorf("candidate artifact %s not found", cand)
			}
			if artRec.Artifact.Name != rt.ToolName {
				r.mu.Unlock()
				return v1.AliasRoute{}, fmt.Errorf("candidate artifact %s belongs to %q, expected %q", cand, artRec.Artifact.Name, rt.ToolName)
			}
			if artRec.State != model.ArtifactActive {
				r.mu.Unlock()
				return v1.AliasRoute{}, fmt.Errorf("candidate artifact %s is in state %s, expected active", cand, artRec.State)
			}
		}
		rt.CandidateHash = cand
	}
	rt.Mode = mode
	rt.CanaryWeight = canaryWeight
	if err := r.commitLocked(rt); err != nil {
		r.mu.Unlock()
		return v1.AliasRoute{}, err
	}
	r.mu.Unlock()

	if r.bus != nil {
		_ = r.bus.Publish(ctx, cloudevents.NewEvent(
			cloudevents.EventRouteBound,
			"evoregistry://core/router",
			aliasURI,
			map[string]any{
				"alias_uri":     aliasURI,
				"tool_name":     rt.ToolName,
				"primary_hash":  rt.PrimaryHash,
				"mode":          rt.Mode,
				"canary_weight": rt.CanaryWeight,
			},
		))
	}
	return rt, nil
}

// FindAliasByTool 查找指定工具对应的主稳定别名。
func (r *Router) FindAliasByTool(toolName string) (v1.AliasRoute, bool) {
	m := *r.snapshot.Load()
	for _, rt := range m {
		if rt.ToolName == toolName {
			return rt, true
		}
	}
	return v1.AliasRoute{}, false
}
