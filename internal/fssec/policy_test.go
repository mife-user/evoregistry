package fssec

import (
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestValidateRules_BasicAndFailClosed(t *testing.T) {
	base := t.TempDir()
	allowed := filepath.Join(base, "allowed")
	sub := filepath.Join(allowed, "sub")
	outside := filepath.Join(base, "allowed2") // 前缀欺骗测试
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	// 空规则直接放行
	if res, err := ValidateRules(nil, nil); err != nil || len(res) != 0 {
		t.Fatalf("empty rules should pass, got res=%v err=%v", res, err)
	}

	// 未配置 allowed_fs_roots 时 Fail-Closed
	if _, err := ValidateRules([]v1.FSAllowRule{{Alias: "desk", Path: allowed, Mode: "rw"}}, nil); err == nil {
		t.Fatal("expected error when allowed_fs_roots is empty")
	}

	// 合法已存在目录与不存在子目录（回溯祖先解析）
	res, err := ValidateRules([]v1.FSAllowRule{
		{Alias: "sub", Path: sub, Mode: "rw"},
		{Alias: "main", Path: allowed, Mode: "ro"},
	}, []string{allowed + ":rw"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res) != 2 || res[0].Alias != "main" || res[1].Alias != "sub" {
		t.Fatalf("unexpected sorted rules: %+v", res)
	}

	// 前缀欺骗：allowed2 不得匹配 allowed
	if _, err := ValidateRules([]v1.FSAllowRule{
		{Alias: "spoof", Path: outside, Mode: "ro"},
	}, []string{allowed}); err == nil {
		t.Fatal("expected prefix spoof directory to be rejected")
	}

	// 全局 :ro 拒绝工具申请 :rw，允许 :ro
	if _, err := ValidateRules([]v1.FSAllowRule{
		{Alias: "ro_dir", Path: allowed, Mode: "rw"},
	}, []string{allowed + ":ro"}); err == nil {
		t.Fatal("expected rw request under :ro root to be rejected")
	}
	if _, err := ValidateRules([]v1.FSAllowRule{
		{Alias: "ro_dir", Path: allowed, Mode: "ro"},
	}, []string{allowed + ":ro"}); err != nil {
		t.Fatalf("expected ro request under :ro root to pass, got %v", err)
	}
}

func TestValidateRules_TraversalInjectionAndSyntax(t *testing.T) {
	base := t.TempDir()
	allowed := filepath.Join(base, "work")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		rule v1.FSAllowRule
	}{
		{"relative path", v1.FSAllowRule{Alias: "a", Path: "relative/dir", Mode: "ro"}},
		{"wildcard", v1.FSAllowRule{Alias: "a", Path: filepath.Join(allowed, "*"), Mode: "ro"}},
		{"comma injection", v1.FSAllowRule{Alias: "a", Path: allowed + ",readonly", Mode: "ro"}},
		{"quote injection", v1.FSAllowRule{Alias: "a", Path: allowed + `"`, Mode: "ro"}},
		{"newline injection", v1.FSAllowRule{Alias: "a", Path: allowed + "\nfoo", Mode: "ro"}},
		{"invalid alias", v1.FSAllowRule{Alias: "../evil", Path: allowed, Mode: "ro"}},
		{"invalid mode", v1.FSAllowRule{Alias: "a", Path: allowed, Mode: "rwx"}},
		{"traversal escape", v1.FSAllowRule{Alias: "a", Path: filepath.Join(allowed, "..", "other"), Mode: "ro"}},
		{"ssh credential dir", v1.FSAllowRule{Alias: "a", Path: filepath.Join(allowed, ".ssh"), Mode: "ro"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateRules([]v1.FSAllowRule{tc.rule}, []string{allowed}); err == nil {
				t.Fatalf("expected case %q to fail", tc.name)
			}
		})
	}

	// 重复 alias 必须拒绝
	if _, err := ValidateRules([]v1.FSAllowRule{
		{Alias: "dup", Path: allowed, Mode: "ro"},
		{Alias: "dup", Path: allowed, Mode: "rw"},
	}, []string{allowed}); err == nil {
		t.Fatal("expected duplicate alias to fail")
	}

	// 根目录必须拒绝
	rootPath := "/"
	if goruntime.GOOS == "windows" {
		rootPath = filepath.VolumeName(allowed) + `\`
	}
	if _, err := ParseAllowedRoots([]string{rootPath}); err == nil {
		t.Fatalf("expected filesystem root %q to be rejected", rootPath)
	}
}

func TestValidateRules_SensitiveSystemPaths(t *testing.T) {
	if goruntime.GOOS == "windows" {
		winSys := `C:\Windows\System32`
		if _, err := ParseAllowedRoots([]string{winSys}); err == nil {
			t.Fatalf("expected protected windows path %q to be rejected", winSys)
		}
		return
	}
	for _, p := range []string{"/etc", "/proc", "/run", "/var/run"} {
		if _, err := ParseAllowedRoots([]string{p}); err == nil {
			t.Fatalf("expected protected unix path %q to be rejected", p)
		}
	}
}

func TestValidateRules_SymlinkEscape(t *testing.T) {
	base := t.TempDir()
	allowed := filepath.Join(base, "allowed")
	secret := filepath.Join(base, "secret")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(secret, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(allowed, "escape")
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("symlink creation unavailable in this environment: %v", err)
	}

	_, err := ValidateRules([]v1.FSAllowRule{
		{Alias: "esc", Path: link, Mode: "ro"},
	}, []string{allowed})
	if err == nil || !strings.Contains(err.Error(), "outside configured allowed_fs_roots") {
		t.Fatalf("expected symlink escape to be rejected, got err=%v", err)
	}
}
