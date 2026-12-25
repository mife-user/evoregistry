package gateway

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/fssec"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

var (
	urlLiteralPattern = regexp.MustCompile(`https?://[^\s"'` + "`" + `<>)\]]+`)
	defaultForbidden  = []string{
		"os.system",
		"subprocess.",
		"eval",
		"exec",
		"__import__",
		"open('/etc/",
		"open(\"/etc/",
		"rm -rf",
	}
)

// AuditResult 汇总双锁安全网关的静态检查结论。
type AuditResult struct {
	Passed     bool     `json:"passed"`
	Violations []string `json:"violations,omitempty"`
	ChecksRun  []string `json:"checks_run"`
}

// SecurityGateway 作为验证面第一道防线（L1 快速门禁），执行权限契约双锁与分层静态扫描。
type SecurityGateway struct {
	store            store.Store
	ledger           *ledger.Service
	pythonAST        *PythonASTAnalyzer
	requirePythonAST atomic.Bool
	fsMu             sync.RWMutex
	allowedFSRoots   []string
}

func NewSecurityGateway(st store.Store, led *ledger.Service) *SecurityGateway {
	return &SecurityGateway{
		store:     st,
		ledger:    led,
		pythonAST: NewPythonASTAnalyzer(),
	}
}

// SetRequirePythonAST 控制提交 Python 制品时若宿主缺失 python3 是否 Fail-Closed 拒绝过审。
func (g *SecurityGateway) SetRequirePythonAST(req bool) {
	g.requirePythonAST.Store(req)
}

// SetAllowedFSRoots 设置宿主全局文件系统白名单根路径上限（用于校验制品 fs_allowlist）。
func (g *SecurityGateway) SetAllowedFSRoots(roots []string) {
	g.fsMu.Lock()
	defer g.fsMu.Unlock()
	if len(roots) == 0 {
		g.allowedFSRoots = nil
		return
	}
	cp := make([]string, len(roots))
	copy(cp, roots)
	g.allowedFSRoots = cp
}

func (g *SecurityGateway) getAllowedFSRoots() []string {
	g.fsMu.RLock()
	defer g.fsMu.RUnlock()
	if len(g.allowedFSRoots) == 0 {
		return nil
	}
	cp := make([]string, len(g.allowedFSRoots))
	copy(cp, g.allowedFSRoots)
	return cp
}

// RegisterSubscriptions 挂载事件总线监听新提交的 draft 制品。
func (g *SecurityGateway) RegisterSubscriptions(bus events.EventBus) {
	bus.Subscribe(cloudevents.EventArtifactDraftCreated, g.HandleDraftCreated)
}

// HandleDraftCreated 消费 draft_created 事件，执行双锁与静态代码扫描并推进账本状态。
func (g *SecurityGateway) HandleDraftCreated(ctx context.Context, evt cloudevents.Event) error {
	contentHash, _ := evt.Data["content_hash"].(string)
	runID, _ := evt.Data["run_id"].(string)
	rec, ok := g.store.GetArtifact(contentHash)
	if !ok {
		return fmt.Errorf("gateway: artifact %s not found", contentHash)
	}
	// 幂等保护：仅 pending_audit 状态需要执行静态审计（避免重复签发或非法跃迁）。
	if rec.State != model.ArtifactPendingAudit {
		return nil
	}

	var parentArt v1.ToolArtifact
	if rec.Artifact.ParentHash != "" {
		if pRec, exists := g.store.GetArtifact(rec.Artifact.ParentHash); exists {
			parentArt = pRec.Artifact
		}
	}

	res := g.Audit(parentArt, rec.Artifact)
	if !res.Passed {
		att := &v1.Attestation{
			ContentHash: contentHash,
			Stage:       "security_gateway",
			Verdict:     "rejected",
			Summary:     strings.Join(res.Violations, "; "),
			Details:     map[string]any{"violations": res.Violations, "checks": res.ChecksRun},
			IssuedBy:    "evoregistry-gateway",
		}
		rejectEvt := cloudevents.NewEvent(
			cloudevents.EventArtifactAuditRejected,
			"evoregistry://verify/gateway",
			contentHash,
			map[string]any{
				"content_hash": contentHash,
				"tool_name":    rec.Artifact.Name,
				"parent_hash":  rec.Artifact.ParentHash,
				"run_id":       runID,
				"violations":   res.Violations,
			},
		)
		_, err := g.ledger.TransitionWithAttestation(ctx, contentHash, model.ArtifactAuditRejected, att, &rejectEvt)
		if errors.Is(err, store.ErrArtifactTransitionConflict) {
			return nil
		}
		return err
	}

	att := &v1.Attestation{
		ContentHash: contentHash,
		Stage:       "security_gateway",
		Verdict:     "passed",
		Summary:     "dual-lock, syscall guard, and static egress checks passed",
		Details:     map[string]any{"checks": res.ChecksRun},
		IssuedBy:    "evoregistry-gateway",
	}
	passEvt := cloudevents.NewEvent(
		cloudevents.EventArtifactAuditPassed,
		"evoregistry://verify/gateway",
		contentHash,
		map[string]any{
			"content_hash": contentHash,
			"tool_name":    rec.Artifact.Name,
			"parent_hash":  rec.Artifact.ParentHash,
			"run_id":       runID,
			"checks":       res.ChecksRun,
		},
	)
	_, err := g.ledger.TransitionWithAttestation(ctx, contentHash, model.ArtifactTesting, att, &passEvt)
	if errors.Is(err, store.ErrArtifactTransitionConflict) {
		return nil
	}
	return err
}

// Audit 对制品执行无状态静态门禁评估：权限与契约双锁 -> 高危调用扫描 -> URL 字面量白名单校验。
func (g *SecurityGateway) Audit(parent, candidate v1.ToolArtifact) AuditResult {
	res := AuditResult{
		Passed:    true,
		ChecksRun: []string{"dual_lock", "forbidden_syscalls", "static_egress_allowlist"},
	}

	// 1. 权限与契约双锁校验
	if err := model.ValidateMutationLocks(parent, candidate); err != nil {
		res.Passed = false
		res.Violations = append(res.Violations, err.Error())
	}

	// 2. 高危系统调用与危险语法静态拦截（使用词边界/调用形态匹配，避免 "exec" 误报匹配到 "def execute()"）
	code := candidate.Payload.SourceCode
	forbidden := append([]string{}, defaultForbidden...)
	forbidden = append(forbidden, candidate.SecurityManifest.ForbiddenSyscalls...)
	seen := make(map[string]bool)
	for _, token := range forbidden {
		t := strings.TrimSpace(token)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		if matchesForbiddenToken(code, t) {
			res.Passed = false
			res.Violations = append(res.Violations, fmt.Sprintf("forbidden call detected in source_code: %q", t))
		}
	}

	// 3. 静态 URL 字面量白名单校验（运行时由 ControlledEgressProxy 做 L2 最终强制兜底）
	urls := urlLiteralPattern.FindAllString(code, -1)
	if len(urls) > 0 {
		compiled := make([]*regexp.Regexp, 0, len(candidate.SecurityManifest.EgressAllowlist))
		for _, pattern := range candidate.SecurityManifest.EgressAllowlist {
			re, err := regexp.Compile(pattern)
			if err != nil {
				res.Passed = false
				res.Violations = append(res.Violations, fmt.Sprintf("invalid egress regex %q: %v", pattern, err))
				continue
			}
			compiled = append(compiled, re)
		}
		for _, u := range urls {
			allowed := false
			for _, re := range compiled {
				if re.MatchString(u) {
					allowed = true
					break
				}
			}
			if !allowed {
				res.Passed = false
				res.Violations = append(res.Violations, fmt.Sprintf("unauthorized egress URL literal %q not in egress_allowlist", u))
			}
		}
	}

	// 4. 文件系统白名单校验（对照宿主全局 allowed_fs_roots，Fail-Closed）
	if len(candidate.SecurityManifest.FSAllowlist) > 0 {
		res.ChecksRun = append(res.ChecksRun, "fs_allowlist")
		if _, fsErr := fssec.ValidateRules(candidate.SecurityManifest.FSAllowlist, g.getAllowedFSRoots()); fsErr != nil {
			res.Passed = false
			res.Violations = append(res.Violations, fmt.Sprintf("[fs_allowlist] %s", fsErr.Error()))
		}
	}

	// 5. Node.js 静态高危模块与 API 守卫（补齐非 Python 制品的 L1 防护）
	if !isPythonArtifact(candidate) {
		res.ChecksRun = append(res.ChecksRun, "node_static_guard")
		for _, v := range inspectNodeSource(code) {
			res.Passed = false
			res.Violations = append(res.Violations, v)
		}
	}

	// 6. 隔离态 Python AST 深度静态扫描（拦截别名导入、反射绕过、原始 socket 与语法错误）
	reqAST := g.requirePythonAST.Load()
	if g.pythonAST != nil {
		astViolations, ran := g.pythonAST.Inspect(candidate)
		if ran {
			res.ChecksRun = append(res.ChecksRun, "python_ast")
			if len(astViolations) > 0 {
				res.Passed = false
				res.Violations = append(res.Violations, astViolations...)
			}
		} else if reqAST && isPythonArtifact(candidate) {
			res.Passed = false
			res.Violations = append(res.Violations, "[python_ast] python3 interpreter unavailable in fail-closed mode")
		}
	} else if reqAST && isPythonArtifact(candidate) {
		res.Passed = false
		res.Violations = append(res.Violations, "[python_ast] python AST analyzer unavailable in fail-closed mode")
	}

	return res
}

var bareTokenRegexCache sync.Map

// matchesForbiddenToken 区分裸函数名（如 eval/exec 须匹配调用形态 \beval\s*\(）与路径/模块前缀规则，避免误杀 execute 等正常标识符。
func matchesForbiddenToken(code, token string) bool {
	isBareIdent := true
	for _, r := range token {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			isBareIdent = false
			break
		}
	}
	if isBareIdent {
		if cached, ok := bareTokenRegexCache.Load(token); ok {
			return cached.(*regexp.Regexp).MatchString(code)
		}
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(token) + `\s*\(`)
		bareTokenRegexCache.Store(token, re)
		return re.MatchString(code)
	}
	return strings.Contains(code, token)
}

var (
	nodeForbiddenModuleRe = regexp.MustCompile(`(?i)(?:require\s*\(\s*['"](?:node:)?(child_process|worker_threads|vm|inspector|cluster|dgram)['"]\s*\)|from\s*['"](?:node:)?(child_process|worker_threads|vm|inspector|cluster|dgram)['"]|import\s*\(\s*['"](?:node:)?(child_process|worker_threads|vm|inspector|cluster|dgram)['"]\s*\))`)
	nodeForbiddenAPIRe    = regexp.MustCompile(`\bprocess\s*\.\s*(binding|dlopen|_linkedBinding)\b`)
)

func inspectNodeSource(code string) []string {
	var out []string
	if m := nodeForbiddenModuleRe.FindString(code); m != "" {
		out = append(out, fmt.Sprintf("[node_static_guard] forbidden module import detected: %q", m))
	}
	if m := nodeForbiddenAPIRe.FindString(code); m != "" {
		out = append(out, fmt.Sprintf("[node_static_guard] forbidden process API detected: %q", m))
	}
	return out
}
