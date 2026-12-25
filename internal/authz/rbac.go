package authz

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/evoregistry/evoregistry/internal/fssec"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

type principalCtxKey struct{}

// WithPrincipal 将已认证的 RBAC 主体绑定到请求上下文中。
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PrincipalFromContext 从上下文读取已认证的 RBAC 主体。
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

const (
	DefaultNamespace = "default"
	WildcardNS       = "*"
)

// Role 定义 RBAC 角色枚举。
type Role string

const (
	RoleViewer         Role = "viewer"
	RoleDeveloper      Role = "developer"
	RoleReleaseManager Role = "release_manager"
	RoleSecurityAdmin  Role = "security_admin"
	RoleSuperAdmin     Role = "super_admin"
)

// Permission 定义最小权限操作标识。
type Permission string

const (
	PermArtifactRead             Permission = "artifact:read"
	PermArtifactWrite            Permission = "artifact:write"
	PermRouteRead                Permission = "route:read"
	PermRouteManage              Permission = "route:manage"
	PermApprovalRead             Permission = "approval:read"
	PermApprovalRelease          Permission = "approval:release"
	PermApprovalSecurityManifest Permission = "approval:security_manifest"
	PermAuditRead                Permission = "audit:read"
	PermAuditExport              Permission = "audit:export"
	PermVCRRead                  Permission = "vcr:read"
	PermPolicyRead               Permission = "policy:read"
	PermSkillWrite               Permission = "skill:write"
)

var (
	ErrUnauthenticated = errors.New("unauthenticated: missing bearer token")
	ErrInvalidToken    = errors.New("forbidden: invalid bearer token")
	ErrForbidden       = errors.New("forbidden: insufficient role or namespace permission")

	namespacePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

	rolePermissions = map[Role]map[Permission]bool{
		RoleViewer: {
			PermArtifactRead: true,
			PermRouteRead:    true,
			PermApprovalRead: true,
			PermAuditRead:    true,
		},
		RoleDeveloper: {
			PermArtifactRead:  true,
			PermRouteRead:     true,
			PermApprovalRead:  true,
			PermAuditRead:     true,
			PermArtifactWrite: true,
			PermSkillWrite:    true,
		},
		RoleReleaseManager: {
			PermArtifactRead:    true,
			PermRouteRead:       true,
			PermApprovalRead:    true,
			PermAuditRead:       true,
			PermApprovalRelease: true,
			PermRouteManage:     true,
		},
		RoleSecurityAdmin: {
			PermArtifactRead:             true,
			PermRouteRead:                true,
			PermApprovalRead:             true,
			PermAuditRead:                true,
			PermApprovalSecurityManifest: true,
			PermAuditExport:              true,
			PermVCRRead:                  true,
			PermPolicyRead:               true,
		},
		RoleSuperAdmin: {
			PermArtifactRead:             true,
			PermArtifactWrite:            true,
			PermRouteRead:                true,
			PermRouteManage:              true,
			PermApprovalRead:             true,
			PermApprovalRelease:          true,
			PermApprovalSecurityManifest: true,
			PermAuditRead:                true,
			PermAuditExport:              true,
			PermVCRRead:                  true,
			PermPolicyRead:               true,
			PermSkillWrite:               true,
		},
	}
)

// ValidateRole 校验 RBAC 角色合法性。
func ValidateRole(r Role) error {
	if _, ok := rolePermissions[r]; !ok {
		return fmt.Errorf("unsupported RBAC role %q", r)
	}
	return nil
}

// NormalizeNamespace 规范化并校验多租户命名空间名（仅允许小写字母、数字、点、短横线、下划线）。
func NormalizeNamespace(ns string) (string, error) {
	ns = strings.ToLower(strings.TrimSpace(ns))
	if ns == "" {
		return DefaultNamespace, nil
	}
	if ns == WildcardNS {
		return "", errors.New("wildcard namespace '*' is only allowed in RBAC grants")
	}
	if strings.Contains(ns, "..") || strings.ContainsAny(ns, "/\\") {
		return "", fmt.Errorf("invalid namespace %q: path traversal delimiters forbidden", ns)
	}
	if !namespacePattern.MatchString(ns) {
		return "", fmt.Errorf("invalid namespace %q (expected ^[a-z0-9][a-z0-9._-]{0,62}$)", ns)
	}
	return ns, nil
}

// ExtractNamespace 从资源名称（如 tenant-a/tool:pay）提取命名空间；无前缀或前缀非法时返回 default。
func ExtractNamespace(resourceName string) string {
	resourceName = strings.TrimSpace(resourceName)
	idx := strings.IndexByte(resourceName, '/')
	if idx <= 0 {
		return DefaultNamespace
	}
	ns, err := NormalizeNamespace(resourceName[:idx])
	if err != nil {
		return DefaultNamespace
	}
	return ns
}

// ExtractNamespaceStrict 用于写路径：若资源名称包含 '/' 则严格校验命名空间前缀且禁止多级斜杠。
func ExtractNamespaceStrict(resourceName string) (string, error) {
	resourceName = strings.TrimSpace(resourceName)
	idx := strings.IndexByte(resourceName, '/')
	if idx < 0 {
		return DefaultNamespace, nil
	}
	if idx == 0 {
		return "", fmt.Errorf("invalid resource name %q: empty namespace prefix", resourceName)
	}
	if strings.ContainsRune(resourceName[idx+1:], '/') {
		return "", fmt.Errorf("invalid resource name %q: nested namespaces are forbidden", resourceName)
	}
	return NormalizeNamespace(resourceName[:idx])
}

// Principal 表示已配置的多租户 RBAC 身份主体。
type Principal struct {
	ID         string   `json:"id"`
	Token      string   `json:"-"` // 严禁在 API 输出中泄露原始 Token
	Roles      []Role   `json:"roles"`
	Namespaces []string `json:"namespaces"`
}

type hashedPrincipal struct {
	principal Principal
	tokenHash [32]byte
}

// Authorizer 实现基于 SHA-256 哈希 + 常量时间比对的多租户 RBAC 鉴权器。
type Authorizer struct {
	devMode    bool
	enabled    bool
	byHash     map[[32]byte]hashedPrincipal
	principals []hashedPrincipal
}

// NewAuthorizer 构建 RBAC 鉴权器；若提供 legacyAdminToken 则自动注册兼容的 super_admin 主体。
// 仅当 mode 显式等于 "dev" 时允许免密开发模式，空字符串不再静默降级为 dev。
func NewAuthorizer(mode, legacyAdminToken string, configured []Principal) (*Authorizer, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	devMode := m == "dev"

	a := &Authorizer{
		devMode: devMode,
		byHash:  make(map[[32]byte]hashedPrincipal),
	}
	seenIDs := make(map[string]bool)

	if tok := strings.TrimSpace(legacyAdminToken); tok != "" {
		if err := a.addPrincipalChecked(Principal{
			ID:         "admin-token",
			Token:      tok,
			Roles:      []Role{RoleSuperAdmin},
			Namespaces: []string{WildcardNS},
		}, seenIDs); err != nil {
			return nil, err
		}
	}

	for _, p := range configured {
		p.ID = strings.TrimSpace(p.ID)
		p.Token = strings.TrimSpace(p.Token)
		if p.ID == "" {
			return nil, errors.New("RBAC principal id is required")
		}
		if p.Token == "" {
			return nil, fmt.Errorf("RBAC principal %q token is required", p.ID)
		}
		if len(p.Roles) == 0 {
			return nil, fmt.Errorf("RBAC principal %q must have at least one role", p.ID)
		}
		roles := make([]Role, 0, len(p.Roles))
		for _, r := range p.Roles {
			nr := Role(strings.ToLower(strings.TrimSpace(string(r))))
			if err := ValidateRole(nr); err != nil {
				return nil, fmt.Errorf("RBAC principal %q: %w", p.ID, err)
			}
			roles = append(roles, nr)
		}
		nss := p.Namespaces
		if len(nss) == 0 {
			nss = []string{DefaultNamespace}
		}
		normNS := make([]string, 0, len(nss))
		for _, ns := range nss {
			if strings.TrimSpace(ns) == WildcardNS {
				normNS = append(normNS, WildcardNS)
				continue
			}
			clean, err := NormalizeNamespace(ns)
			if err != nil {
				return nil, fmt.Errorf("RBAC principal %q: %w", p.ID, err)
			}
			normNS = append(normNS, clean)
		}
		if err := a.addPrincipalChecked(Principal{
			ID:         p.ID,
			Token:      p.Token,
			Roles:      roles,
			Namespaces: normNS,
		}, seenIDs); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func (a *Authorizer) addPrincipalChecked(p Principal, seenIDs map[string]bool) error {
	if seenIDs[strings.ToLower(p.ID)] {
		return fmt.Errorf("duplicate RBAC principal id %q", p.ID)
	}
	sum := sha256.Sum256([]byte(p.Token))
	if _, exists := a.byHash[sum]; exists {
		return fmt.Errorf("duplicate RBAC token configured for principal %q", p.ID)
	}
	seenIDs[strings.ToLower(p.ID)] = true
	p.Token = "" // 仅保留哈希摘要，避免明文 Token 常驻内存
	hp := hashedPrincipal{principal: p, tokenHash: sum}
	a.byHash[sum] = hp
	a.principals = append(a.principals, hp)
	a.enabled = true
	return nil
}

// ValidateStartup 在非 dev 模式下强制检查至少存在一个有效 AdminToken 或 RBAC 主体（Fail-Closed）。
func (a *Authorizer) ValidateStartup() error {
	if a == nil {
		return errors.New("authz authorizer is nil")
	}
	if !a.devMode && !a.enabled {
		return errors.New("non-dev mode requires admin_token or auth.principals (fail-closed)")
	}
	return nil
}

// DevMode 返回当前是否为显式 dev 免密开发模式。
func (a *Authorizer) DevMode() bool {
	return a != nil && a.devMode
}

// Enabled 返回是否已显式启用 RBAC 主体或 AdminToken。
func (a *Authorizer) Enabled() bool {
	return a != nil && a.enabled
}

// Authenticate 从 HTTP Authorization: Bearer <token> 头识别主体身份。
func (a *Authorizer) Authenticate(r *http.Request) (Principal, error) {
	if a == nil {
		return Principal{}, ErrUnauthenticated
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !a.enabled {
		if a.devMode {
			return Principal{
				ID:         "dev-local",
				Roles:      []Role{RoleSuperAdmin},
				Namespaces: []string{WildcardNS},
			}, nil
		}
		return Principal{}, ErrUnauthenticated
	}
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return Principal{}, ErrUnauthenticated
	}
	provided := strings.TrimSpace(auth[len(prefix):])
	if provided == "" {
		return Principal{}, ErrUnauthenticated
	}
	sum := sha256.Sum256([]byte(provided))
	if hp, ok := a.byHash[sum]; ok && subtle.ConstantTimeCompare(hp.tokenHash[:], sum[:]) == 1 {
		cp := hp.principal
		cp.Token = ""
		cp.Roles = append([]Role(nil), hp.principal.Roles...)
		cp.Namespaces = append([]string(nil), hp.principal.Namespaces...)
		return cp, nil
	}
	return Principal{}, ErrInvalidToken
}

// Authorize 同时校验主体对目标 namespace 的租户隔离访问权与 RBAC 最小操作权限。
func (a *Authorizer) Authorize(p Principal, perm Permission, namespace string) error {
	if !HasNamespaceAccess(p, namespace) {
		return fmt.Errorf("%w: principal %q has no access to namespace %q", ErrForbidden, p.ID, namespace)
	}
	if !HasPermission(p, perm) {
		return fmt.Errorf("%w: principal %q lacks permission %q", ErrForbidden, p.ID, perm)
	}
	return nil
}

// HasPermission 判断主体是否具备指定权限。
func HasPermission(p Principal, perm Permission) bool {
	for _, r := range p.Roles {
		if perms, ok := rolePermissions[r]; ok && perms[perm] {
			return true
		}
	}
	return false
}

// HasNamespaceAccess 判断主体是否可访问指定多租户命名空间。
func HasNamespaceAccess(p Principal, namespace string) bool {
	target := strings.ToLower(strings.TrimSpace(namespace))
	if target == "" {
		target = DefaultNamespace
	}
	for _, ns := range p.Namespaces {
		if ns == WildcardNS || ns == target {
			return true
		}
	}
	return false
}

// HasSecurityManifestChange 顺序无关地检测父子制品之间 SecurityManifest 是否发生变更。
func HasSecurityManifestChange(parent, child v1.SecurityManifest) bool {
	return !equalStringSet(parent.EgressAllowlist, child.EgressAllowlist) ||
		!equalStringSet(parent.ForbiddenSyscalls, child.ForbiddenSyscalls) ||
		!equalFSAllowlist(parent.FSAllowlist, child.FSAllowlist)
}

func equalFSAllowlist(a, b []v1.FSAllowRule) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	na := make([]string, 0, len(a))
	for _, r := range a {
		na = append(na, fssec.NormalizeRuleKey(r))
	}
	nb := make([]string, 0, len(b))
	for _, r := range b {
		nb = append(nb, fssec.NormalizeRuleKey(r))
	}
	return equalStringSet(na, nb)
}

func equalStringSet(a, b []string) bool {
	na := normalizeStringSet(a)
	nb := normalizeStringSet(b)
	if len(na) != len(nb) {
		return false
	}
	for i := range na {
		if na[i] != nb[i] {
			return false
		}
	}
	return true
}

func normalizeStringSet(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		s := strings.TrimSpace(item)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
