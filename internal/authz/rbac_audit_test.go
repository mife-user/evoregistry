package authz

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestRBACRolesNamespacesAndFailClosed(t *testing.T) {
	// 1. 非 dev 模式未配置任何主体与 AdminToken -> Fail-Closed
	prodEmpty, err := NewAuthorizer("production", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/tools", nil)
	if _, err := prodEmpty.Authenticate(req); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated in non-dev mode without auth config, got %v", err)
	}
	if err := prodEmpty.ValidateStartup(); err == nil {
		t.Fatal("expected ValidateStartup error in non-dev mode without auth config")
	}
	emptyMode, err := NewAuthorizer("", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := emptyMode.ValidateStartup(); err == nil {
		t.Fatal("expected empty mode NOT to default to dev and fail ValidateStartup")
	}
	if _, err := NewAuthorizer("production", "tok", []Principal{
		{ID: "admin-token", Token: "other", Roles: []Role{RoleViewer}, Namespaces: []string{"default"}},
	}); err == nil {
		t.Fatal("expected duplicate principal id admin-token rejected")
	}
	if _, err := NewAuthorizer("production", "", []Principal{
		{ID: "u1", Token: "same-tok", Roles: []Role{RoleViewer}, Namespaces: []string{"default"}},
		{ID: "u2", Token: "same-tok", Roles: []Role{RoleViewer}, Namespaces: []string{"default"}},
	}); err == nil {
		t.Fatal("expected duplicate RBAC token rejected")
	}

	// 2. 五角色 + 多租户 Namespace 隔离
	az, err := NewAuthorizer("production", "legacy-admin", []Principal{
		{ID: "dev-a", Token: "tok-dev-a", Roles: []Role{RoleDeveloper}, Namespaces: []string{"tenant-a"}},
		{ID: "rel-a", Token: "tok-rel-a", Roles: []Role{RoleReleaseManager}, Namespaces: []string{"tenant-a"}},
		{ID: "sec-a", Token: "tok-sec-a", Roles: []Role{RoleSecurityAdmin}, Namespaces: []string{"tenant-a"}},
		{ID: "view-all", Token: "tok-view", Roles: []Role{RoleViewer}, Namespaces: []string{"*"}},
	})
	if err != nil {
		t.Fatalf("NewAuthorizer failed: %v", err)
	}

	authReq := func(tok string) Principal {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		p, err := az.Authenticate(r)
		if err != nil {
			t.Fatalf("authenticate %s failed: %v", tok, err)
		}
		if p.Token != "" {
			t.Fatalf("Authenticate must clear raw Token field")
		}
		return p
	}

	devA := authReq("tok-dev-a")
	relA := authReq("tok-rel-a")
	secA := authReq("tok-sec-a")
	viewAll := authReq("tok-view")
	legacyAdmin := authReq("legacy-admin")

	// dev-a 可写 tenant-a，不可写 tenant-b，不可审批发布，不可导出审计
	if err := az.Authorize(devA, PermArtifactWrite, "tenant-a"); err != nil {
		t.Fatalf("dev-a should write tenant-a: %v", err)
	}
	if err := az.Authorize(devA, PermArtifactWrite, "tenant-b"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("dev-a must not access tenant-b, got %v", err)
	}
	if err := az.Authorize(devA, PermApprovalRelease, "tenant-a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("dev-a must not approve release, got %v", err)
	}
	if err := az.Authorize(devA, PermAuditExport, "tenant-a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("dev-a must not export audit, got %v", err)
	}

	// rel-a 可审批发布，不可审批安全清单变更
	if err := az.Authorize(relA, PermApprovalRelease, "tenant-a"); err != nil {
		t.Fatalf("rel-a should approve release: %v", err)
	}
	if err := az.Authorize(relA, PermApprovalSecurityManifest, "tenant-a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("rel-a must not approve security manifest, got %v", err)
	}

	// sec-a 可审批安全清单变更与导出审计，不可审批发布
	if err := az.Authorize(secA, PermApprovalSecurityManifest, "tenant-a"); err != nil {
		t.Fatalf("sec-a should approve security manifest: %v", err)
	}
	if err := az.Authorize(secA, PermAuditExport, "tenant-a"); err != nil {
		t.Fatalf("sec-a should export audit: %v", err)
	}
	if err := az.Authorize(secA, PermApprovalRelease, "tenant-a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("sec-a must not approve release, got %v", err)
	}

	// viewer 仅只读
	if err := az.Authorize(viewAll, PermArtifactRead, "tenant-z"); err != nil {
		t.Fatalf("viewer should read tenant-z: %v", err)
	}
	if err := az.Authorize(viewAll, PermArtifactWrite, "tenant-z"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer must not write, got %v", err)
	}

	// 遗留 AdminToken 兼容 super_admin
	if err := az.Authorize(legacyAdmin, PermAuditExport, "tenant-z"); err != nil {
		t.Fatalf("legacy admin should have super_admin access: %v", err)
	}

	// 非法 Token
	badReq := httptest.NewRequest(http.MethodGet, "/", nil)
	badReq.Header.Set("Authorization", "Bearer wrong-token")
	if _, err := az.Authenticate(badReq); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken, got %v", err)
	}

	// 命名空间校验
	for _, badNS := range []string{"../etc", "a/b", "-leading", "bad space", "*"} {
		if _, err := NormalizeNamespace(badNS); err == nil {
			t.Errorf("expected invalid namespace %q rejected", badNS)
		}
	}
	if got := ExtractNamespace("tenant-a/tool:pay"); got != "tenant-a" {
		t.Fatalf("expected tenant-a, got %q", got)
	}
	if got := ExtractNamespace("tool:plain"); got != DefaultNamespace {
		t.Fatalf("expected default, got %q", got)
	}

	// 安全清单变更检测（顺序无关）
	m1 := v1.SecurityManifest{EgressAllowlist: []string{"a", "b"}, ForbiddenSyscalls: []string{"exec"}}
	m2 := v1.SecurityManifest{EgressAllowlist: []string{"b", "a"}, ForbiddenSyscalls: []string{"exec"}}
	m3 := v1.SecurityManifest{EgressAllowlist: []string{"a", "b", "c"}, ForbiddenSyscalls: []string{"exec"}}
	if HasSecurityManifestChange(m1, m2) {
		t.Fatal("expected reordered identical security manifests to report no change")
	}
	if !HasSecurityManifestChange(m1, m3) {
		t.Fatal("expected added egress allowlist entry to report change")
	}
}

func TestAuditLogHashChainPersistenceAndExport(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "audit.jsonl")

	al, err := NewAuditLog(logFile, 100)
	if err != nil {
		t.Fatalf("NewAuditLog failed: %v", err)
	}

	// 并发写入测试 (-race)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			al.Record(AuditEntry{
				Namespace: "tenant-a",
				ActorID:   "dev-a",
				ActorRoles: []Role{RoleDeveloper},
				Action:    "artifact.submit",
				Resource:  "=CMD|'/C calc'!A0", // CSV 公式注入样本
				Outcome:   "allowed",
				Details:   map[string]any{"idx": idx},
			})
		}(i)
	}
	wg.Wait()
	if ok, broken, err := al.VerifyChain(); !ok {
		t.Fatalf("expected valid hash chain, broken=%d err=%v", broken, err)
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}

	// 重新加载 JSONL 文件必须校验通过
	reloaded, err := NewAuditLog(logFile, 100)
	if err != nil {
		t.Fatalf("reload AuditLog failed: %v", err)
	}
	defer reloaded.Close()

	// NDJSON 导出
	var ndjsonBuf bytes.Buffer
	ndReceipt, err := reloaded.ExportNDJSON(&ndjsonBuf, AuditFilter{Namespace: "tenant-a"})
	if err != nil || !ndReceipt.Verified || ndReceipt.Count != 10 || !strings.HasPrefix(ndReceipt.ExportSHA256, "sha256:") {
		t.Fatalf("unexpected NDJSON export receipt: err=%v receipt=%+v", err, ndReceipt)
	}

	// CSV 导出防公式注入
	var csvBuf bytes.Buffer
	csvReceipt, err := reloaded.ExportCSV(&csvBuf, AuditFilter{})
	if err != nil || !csvReceipt.Verified || csvReceipt.Count != 10 {
		t.Fatalf("unexpected CSV export receipt: err=%v receipt=%+v", err, csvReceipt)
	}
	if !strings.Contains(csvBuf.String(), "'=CMD|'/C calc'!A0") {
		t.Fatalf("expected CSV formula neutralization prefix, got:\n%s", csvBuf.String())
	}

	// 篡改持久化 JSONL 必须被 NewAuditLog 检测拒绝
	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var first AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	first.Outcome = "tampered"
	badLine, _ := json.Marshal(first)
	lines[0] = string(badLine)
	if err := os.WriteFile(logFile, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAuditLog(logFile, 100); err == nil {
		t.Fatal("expected tampered audit log JSONL to fail integrity verification")
	}
}

func TestAuditLogStreamingFullDiskAndHardening(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "stream_audit.jsonl")

	al, err := NewAuditLogWithOptions(logFile, 5, true)
	if err != nil {
		t.Fatalf("NewAuditLogWithOptions failed: %v", err)
	}
	for i := 0; i < 12; i++ {
		if _, err := al.RecordErr(AuditEntry{
			Namespace:  "tenant-a",
			ActorID:    "dev-a",
			ActorRoles: []Role{RoleDeveloper},
			Action:     "artifact.submit",
			Resource:   "tool:item",
			Outcome:    "allowed",
			Details:    map[string]any{"idx": i},
		}); err != nil {
			t.Fatalf("RecordErr(%d) failed: %v", i, err)
		}
	}

	// VerifyChain 必须验证全盘 12 条（超越 maxInMem=5）
	if ok, broken, err := al.VerifyChain(); !ok || err != nil {
		t.Fatalf("expected full-disk VerifyChain ok, got ok=%v broken=%d err=%v", ok, broken, err)
	}

	// ExportNDJSON / ExportCSV 必须流式导出全盘 12 条
	var ndBuf bytes.Buffer
	ndReceipt, err := al.ExportNDJSON(&ndBuf, AuditFilter{Namespace: "tenant-a"})
	if err != nil || !ndReceipt.Verified || ndReceipt.Count != 12 {
		t.Fatalf("expected 12 NDJSON records from disk, got err=%v receipt=%+v", err, ndReceipt)
	}
	var csvBuf bytes.Buffer
	csvReceipt, err := al.ExportCSV(&csvBuf, AuditFilter{Namespace: "tenant-a"})
	if err != nil || !csvReceipt.Verified || csvReceipt.Count != 12 {
		t.Fatalf("expected 12 CSV records from disk, got err=%v receipt=%+v", err, csvReceipt)
	}

	// 写入 >4MB 单条审计记录并重新加载（突破旧 4MB bufio.Scanner 上限）
	bigVal := strings.Repeat("X", 5*1024*1024)
	if _, err := al.RecordErr(AuditEntry{
		Namespace: "tenant-a",
		ActorID:   "dev-a",
		Action:    "artifact.large",
		Resource:  "tool:big",
		Outcome:   "allowed",
		Details:   map[string]any{"blob": bigVal},
	}); err != nil {
		t.Fatalf("RecordErr(>4MB) failed: %v", err)
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewAuditLogWithOptions(logFile, 5, true)
	if err != nil {
		t.Fatalf("reload with >4MB entry failed: %v", err)
	}
	defer reloaded.Close()
	if ok, broken, err := reloaded.VerifyChain(); !ok || err != nil {
		t.Fatalf("reloaded VerifyChain failed: ok=%v broken=%d err=%v", ok, broken, err)
	}

	// sanitizeCSVCell 强化校验
	for _, sample := range []string{"\v=1+1", "\f+1+1", "\u00a0-1+1", "|cmd", "%COMSPEC%"} {
		got := sanitizeCSVCell(sample)
		if !strings.HasPrefix(got, "'") {
			t.Fatalf("expected sanitizeCSVCell(%q) to prefix single quote, got %q", sample, got)
		}
	}

	// tainted 状态阻断后续写入
	reloaded.tainted = true
	if _, err := reloaded.RecordErr(AuditEntry{Namespace: "tenant-a", ActorID: "x", Action: "a", Outcome: "allowed"}); err == nil {
		t.Fatal("expected tainted AuditLog to reject RecordErr")
	}

	// 篡改早期已淘汰出内存的 seq=1 记录必须被 VerifyChain 检出
	reloaded.tainted = false
	_ = reloaded.Close()
	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var first AuditEntry
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	first.Outcome = "tampered-old"
	badFirst, _ := json.Marshal(first)
	lines[0] = string(badFirst)
	if err := os.WriteFile(logFile, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 用仅加载前 check 的内存场景验证运行时 VerifyChain 会读盘检出 seq=1
	if _, err := NewAuditLogWithOptions(logFile, 5, true); err == nil {
		t.Fatal("expected tampered evicted seq=1 line to fail reload")
	}
}
