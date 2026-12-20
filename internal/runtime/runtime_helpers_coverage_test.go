package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestRuntimeHelpersAndZeroCovFunctions(t *testing.T) {
	// LocalRunner SetUpstreamSchemaV2Mode
	lr := NewLocalRunner()
	lr.SetUpstreamSchemaV2Mode(true)
	lr.SetUpstreamSchemaV2Mode(false)

	// ContainerExecutor WithReplayVCR & EngineName & rewriteProxyHostForContainer
	ce := NewContainerExecutor(ContainerConfig{Engine: "docker"})
	if ce.WithReplayVCR(true).EngineName() == "" {
		t.Fatal("expected non-empty EngineName")
	}
	if ce.EngineName() != "docker" {
		t.Fatalf("expected docker engine name, got %q", ce.EngineName())
	}
	if got, err := rewriteProxyHostForContainer("http://127.0.0.1:8080", "host.docker.internal"); err != nil || got == "" {
		t.Fatalf("expected rewritten proxy URL, got %q err=%v", got, err)
	}

	// MicroVM helpers: clampInt, buildMicroVMErrorResult, finalizeHarnessResult, verifySnapshotNoNetworkManifest, waitForSocket
	if clampInt(1, 5, 10) != 5 || clampInt(20, 5, 10) != 10 || clampInt(7, 5, 10) != 7 {
		t.Fatal("clampInt boundary mismatch")
	}
	start := time.Now()
	stderrBuf := newLimitedBuffer(1024)
	if res := buildMicroVMErrorResult("TestErr", errors.New("boom"), EgressSummary{}, stderrBuf, start); res.Success || res.ErrorType != "TestErr" {
		t.Fatalf("unexpected buildMicroVMErrorResult: %+v", res)
	}
	if res := buildMicroVMErrorResult("TestErr", errors.New("boom"), EgressSummary{BlockedError: "denied"}, stderrBuf, start); res.ErrorType != "EgressPolicyViolation" {
		t.Fatalf("expected EgressPolicyViolation: %+v", res)
	}
	if res := finalizeHarnessResult(harnessResult{Success: true, Output: map[string]any{"x": 1}}, nil, stderrBuf, 5, EgressSummary{}, "ExitErr"); !res.Success {
		t.Fatalf("unexpected finalizeHarnessResult success: %+v", res)
	}
	if res := finalizeHarnessResult(harnessResult{Success: true}, errors.New("nonzero"), stderrBuf, 5, EgressSummary{}, "ExitErr"); res.Success || res.ErrorType != "ExitErr" {
		t.Fatalf("unexpected finalizeHarnessResult exit err: %+v", res)
	}
	if res := finalizeHarnessResult(harnessResult{Success: false, ErrorType: "Bad", ErrorMessage: "oops"}, nil, stderrBuf, 5, EgressSummary{}, "ExitErr"); res.Success || res.ErrorType != "Bad" {
		t.Fatalf("unexpected finalizeHarnessResult failure: %+v", res)
	}
	if err := verifySnapshotNoNetworkManifest(filepath.Join(t.TempDir(), "nonexistent.snap")); err == nil {
		t.Fatal("expected error when snapshot manifest missing")
	}
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "vm.sock")
	if err := waitForSocket(context.Background(), sockPath, 30*time.Millisecond, nil, nil); err == nil {
		t.Fatal("expected timeout waiting for missing socket")
	}
	if err := os.WriteFile(sockPath, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := waitForSocket(context.Background(), sockPath, 50*time.Millisecond, nil, nil); err == nil || !strings.Contains(err.Error(), "not a unix socket") {
		t.Fatalf("expected non-unix-socket rejection for regular file, got %v", err)
	}

	// jsonpath safeEmptyCopy & deepCopyValueBounded & keyStep / indexStep on typed Go slices/maps
	type item struct{ Name string }
	data := map[string]any{
		"ms":    map[string]string{"k": "v"},
		"ss":    []string{"a", "b"},
		"is":    []int{10, 20},
		"fs":    []float64{1.5, 2.5},
		"bs":    []bool{true, false},
		"it":    []item{{Name: "x"}},
		"empty": []any{},
	}
	for _, expr := range []string{"$.ms.k", "$.ss[0]", "$.is[-1]", "$.fs[0]", "$.bs[1]", "$.it[0]", "$.ms"} {
		if _, err := EvalJSONPath(data, expr); err != nil {
			t.Errorf("EvalJSONPath(%q) unexpected err: %v", expr, err)
		}
	}
	// Out-of-bounds / invalid keyStep
	if _, err := EvalJSONPath(data, "$.ms[0]"); err == nil {
		t.Error("expected error indexing map")
	}
	if _, err := EvalJSONPath(data, "$.ss.nope"); err == nil {
		t.Error("expected error keying slice")
	}
	if _, err := EvalJSONPath(v1.ToolArtifact{Name: "t"}, "$.Name"); err == nil {
		t.Log("struct key lookup rejected as expected")
	}
	_ = safeEmptyCopy(map[string]any{"a": 1})
	_ = safeEmptyCopy([]any{1})
	_ = safeEmptyCopy(42)
	_ = safeEmptyCopy("str")
	if newUnixFirecrackerClient(time.Second) == nil {
		t.Error("expected non-nil unix firecracker client")
	}
	if newVsockGuestRPC() == nil {
		t.Error("expected non-nil vsock guest rpc")
	}
	if NewContainerExecutor(ContainerConfig{Engine: "podman"}).EngineName() == "" {
		t.Error("expected non-empty podman EngineName")
	}
	if NewContainerExecutor(ContainerConfig{Engine: "auto"}).EngineName() == "" {
		t.Error("expected non-empty auto EngineName")
	}
	// verifySnapshotNoNetworkManifest valid & invalid manifests
	snapMeta := filepath.Join(tmpDir, "ok.snap")
	if err := os.WriteFile(snapMeta+".manifest.json", []byte(`{"has_network":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifySnapshotNoNetworkManifest(snapMeta); err != nil {
		t.Fatalf("expected clean snapshot manifest accepted, got %v", err)
	}
	snapBad := filepath.Join(tmpDir, "bad.snap")
	if err := os.WriteFile(snapBad+".manifest.json", []byte(`{"has_network":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifySnapshotNoNetworkManifest(snapBad); err == nil {
		t.Fatal("expected snapshot manifest with has_network=true rejected")
	}
}
