package fssec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"sort"
	"strings"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

var aliasPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$`)

// RootRule 表示宿主机全局允许挂载的根目录及其最大权限上限。
type RootRule struct {
	Path     string
	ReadOnly bool
}

// ResolvedRule 表示已通过全局上限与防穿越校验、可用于运行时强制执行的文件系统规则。
type ResolvedRule struct {
	Alias    string
	HostPath string
	Mode     string // "ro" | "rw"
}

// HasWrite 判断规则列表中是否存在任何写入（rw）授权。
func HasWrite(rules []v1.FSAllowRule) bool {
	for _, r := range rules {
		if strings.EqualFold(strings.TrimSpace(r.Mode), v1.FSModeReadWrite) {
			return true
		}
	}
	return false
}

// NormalizeRuleKey 生成用于集合去重/变更检测的规范键（alias|clean_path|mode）。
func NormalizeRuleKey(r v1.FSAllowRule) string {
	alias := strings.TrimSpace(r.Alias)
	mode := strings.ToLower(strings.TrimSpace(r.Mode))
	p := filepath.Clean(strings.TrimSpace(r.Path))
	if goruntime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return alias + "|" + p + "|" + mode
}

// ParseAllowedRoots 解析服务端配置的全局文件系统根白名单（支持末尾可选 :ro / :rw，默认 rw）。
func ParseAllowedRoots(raw []string) ([]RootRule, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]RootRule, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		pathPart, ro := splitRootModeSuffix(trimmed)
		if err := validatePathSyntax(pathPart, "allowed_fs_root"); err != nil {
			return nil, err
		}
		resolved, err := resolveRealPath(pathPart)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed_fs_root %q: %w", pathPart, err)
		}
		if err := checkNotRootOrSensitive(resolved, "allowed_fs_root"); err != nil {
			return nil, err
		}
		out = append(out, RootRule{
			Path:     resolved,
			ReadOnly: ro,
		})
	}
	return out, nil
}

// ValidateRules 校验工具声明的 fs_allowlist 是否合法、未越出宿主机全局 allowed_fs_roots 且未触碰敏感系统目录。
func ValidateRules(rules []v1.FSAllowRule, allowedRoots []string) ([]ResolvedRule, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	if len(allowedRoots) == 0 {
		return nil, errors.New("fs_allowlist declared but no allowed_fs_roots configured on host")
	}
	roots, err := ParseAllowedRoots(allowedRoots)
	if err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		return nil, errors.New("fs_allowlist declared but no allowed_fs_roots configured on host")
	}

	seenAlias := make(map[string]bool, len(rules))
	resolvedList := make([]ResolvedRule, 0, len(rules))
	for i, r := range rules {
		alias := strings.TrimSpace(r.Alias)
		if !aliasPattern.MatchString(alias) {
			return nil, fmt.Errorf("fs_allowlist[%d]: invalid alias %q (expected ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$)", i, r.Alias)
		}
		if seenAlias[alias] {
			return nil, fmt.Errorf("fs_allowlist[%d]: duplicate alias %q", i, alias)
		}
		seenAlias[alias] = true

		mode := strings.ToLower(strings.TrimSpace(r.Mode))
		if mode != v1.FSModeReadOnly && mode != v1.FSModeReadWrite {
			return nil, fmt.Errorf("fs_allowlist[%d]: invalid mode %q (expected ro or rw)", i, r.Mode)
		}

		rawPath := strings.TrimSpace(r.Path)
		if err := validatePathSyntax(rawPath, fmt.Sprintf("fs_allowlist[%d].path", i)); err != nil {
			return nil, err
		}
		realPath, err := resolveRealPath(rawPath)
		if err != nil {
			return nil, fmt.Errorf("fs_allowlist[%d]: resolve path %q: %w", i, rawPath, err)
		}
		if err := checkNotRootOrSensitive(realPath, fmt.Sprintf("fs_allowlist[%d].path", i)); err != nil {
			return nil, err
		}

		matched := false
		matchedWritable := false
		for _, root := range roots {
			if isPathWithin(realPath, root.Path) {
				matched = true
				if !root.ReadOnly {
					matchedWritable = true
				}
			}
		}
		if !matched {
			return nil, fmt.Errorf("fs_allowlist[%d]: path %q is outside configured allowed_fs_roots", i, rawPath)
		}
		if mode == v1.FSModeReadWrite && !matchedWritable {
			return nil, fmt.Errorf("fs_allowlist[%d]: path %q requests rw but matching allowed_fs_roots entry is read-only", i, rawPath)
		}

		resolvedList = append(resolvedList, ResolvedRule{
			Alias:    alias,
			HostPath: realPath,
			Mode:     mode,
		})
	}

	sort.Slice(resolvedList, func(i, j int) bool {
		return resolvedList[i].Alias < resolvedList[j].Alias
	})
	return resolvedList, nil
}

// splitRootModeSuffix 仅识别末尾的 :ro 或 :rw（避免误切 Windows 盘符 C:\... 的冒号）。
func splitRootModeSuffix(raw string) (pathPart string, readOnly bool) {
	lower := strings.ToLower(raw)
	switch {
	case strings.HasSuffix(lower, ":ro"):
		return strings.TrimSpace(raw[:len(raw)-3]), true
	case strings.HasSuffix(lower, ":rw"):
		return strings.TrimSpace(raw[:len(raw)-3]), false
	default:
		return raw, false
	}
}

func validatePathSyntax(p, field string) error {
	if p == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if strings.ContainsAny(p, ",\"\r\n\x00") {
		return fmt.Errorf("%s %q contains forbidden delimiter or control character", field, p)
	}
	if strings.Contains(p, "*") {
		return fmt.Errorf("%s %q must not contain wildcard '*'", field, p)
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s %q must be an absolute path", field, p)
	}
	return nil
}

// resolveRealPath 将路径解析为物理真实路径；若目标末级目录尚不存在，则向上回溯解析最近已存在的祖先目录再拼回剩余段。
func resolveRealPath(raw string) (string, error) {
	cleaned := filepath.Clean(raw)
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return "", err
	}
	if resolved, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
		return filepath.Clean(resolved), nil
	} else if !errors.Is(evalErr, os.ErrNotExist) {
		return "", evalErr
	}

	// 向上查找最近存在的祖先目录
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if base == ".." {
			return "", fmt.Errorf("path %q contains forbidden traversal segment", raw)
		}
		tail = append(tail, base)
		if parent == cur {
			// 已到达驱动器根目录但仍不存在（如未挂载盘符）
			return abs, nil
		}
		cur = parent
		resolvedAncestor, evalErr := filepath.EvalSymlinks(cur)
		if evalErr == nil {
			out := filepath.Clean(resolvedAncestor)
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out), nil
		}
		if !errors.Is(evalErr, os.ErrNotExist) {
			return "", evalErr
		}
	}
}

func isPathWithin(target, root string) bool {
	t := filepath.Clean(target)
	r := filepath.Clean(root)
	if goruntime.GOOS == "windows" {
		t = strings.ToLower(t)
		r = strings.ToLower(r)
	}
	rel, err := filepath.Rel(r, t)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func checkNotRootOrSensitive(resolved, field string) error {
	clean := filepath.Clean(resolved)
	if filepath.Dir(clean) == clean {
		return fmt.Errorf("%s %q must not be a filesystem root directory", field, resolved)
	}

	slash := strings.ToLower(filepath.ToSlash(clean))
	// 任意平台都禁止包含高危凭证子目录段
	for _, part := range strings.Split(slash, "/") {
		switch part {
		case ".ssh", ".aws", ".gnupg":
			return fmt.Errorf("%s %q targets sensitive credential directory %q", field, resolved, part)
		}
	}

	if goruntime.GOOS == "windows" {
		vol := strings.ToLower(filepath.VolumeName(clean))
		if vol != "" {
			winDenied := []string{
				vol + "/windows",
				vol + "/program files",
				vol + "/program files (x86)",
				vol + "/programdata",
			}
			for _, d := range winDenied {
				if slash == d || strings.HasPrefix(slash, d+"/") {
					return fmt.Errorf("%s %q targets protected Windows system directory", field, resolved)
				}
			}
		}
		return nil
	}

	unixDenied := []string{
		"/etc", "/proc", "/sys", "/dev", "/run", "/var/run", "/boot",
		"/sbin", "/usr/bin", "/usr/sbin", "/bin", "/lib", "/lib64",
		"/private/etc", "/private/var/run",
	}
	for _, d := range unixDenied {
		if slash == d || strings.HasPrefix(slash, d+"/") {
			return fmt.Errorf("%s %q targets protected system directory %q", field, resolved, d)
		}
	}
	return nil
}
