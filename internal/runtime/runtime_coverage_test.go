package runtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

type stubFCAPI struct {
	failPath string
	calls    []string
}

func (s *stubFCAPI) Do(_ context.Context, _, method, path string, _ any) error {
	s.calls = append(s.calls, method+" "+path)
	if s.failPath != "" && strings.Contains(path, s.failPath) {
		return errors.New("api error on " + path)
	}
	return nil
}

type stubFCGuest struct {
	res harnessResult
	err error
}

func (s stubFCGuest) Invoke(_ context.Context, _ string, _ uint32, _ MicroVMGuestRequest) (harnessResult, error) {
	return s.res, s.err
}

type stubCmdRunner struct {
	fn func(ctx context.Context, name string, args []string, stdin []byte, stdout, stderr io.Writer) error
}

func (s stubCmdRunner) Run(ctx context.Context, name string, args []string, stdin []byte, stdout, stderr io.Writer) error {
	return s.fn(ctx, name, args, stdin, stdout, stderr)
}

type stubEgressHook struct {
	proxyURL string
	err      error
}

func (s stubEgressHook) Prepare(_ v1.ToolArtifact, _ bool) (*EgressSession, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &EgressSession{
		ProxyURL: s.proxyURL,
		Finish:   func() EgressSummary { return EgressSummary{} },
	}, nil
}

func TestMicroVMExecutorCoverageBranches(t *testing.T) {
	dir := t.TempDir()
	kernel := filepath.Join(dir, "vmlinux")
	rootfs := filepath.Join(dir, "rootfs.ext4")
	snap := filepath.Join(dir, "vm.snap")
	mem := filepath.Join(dir, "vm.mem")
	wasmMod := filepath.Join(dir, "python.wasm")
	nodeMod := filepath.Join(dir, "node.wasm")
	wasmBin := filepath.Join(dir, "wasmtime")
	for _, p := range []string{kernel, rootfs, snap, mem, wasmMod, nodeMod, wasmBin} {
		if err := os.WriteFile(p, []byte("\x00asm\x01\x00\x00\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	art := v1.ToolArtifact{
		Name: "tool:mv_cov",
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage:     "python:3.11-slim",
			TimeoutMS:     2000,
			MemoryLimitMB: 64,
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {'ok': True}"},
	}

	// normalize & BackendName & WithReplayVCR
	execAuto := NewMicroVMExecutor(MicroVMConfig{Backend: "auto"})
	if execAuto.BackendName() == "" {
		t.Fatal("expected non-empty BackendName")
	}
	if execAuto.WithReplayVCR(true).BackendName() == "" {
		t.Fatal("expected non-empty BackendName after WithReplayVCR")
	}
	// Context canceled short-circuit
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if res := execAuto.Execute(cCtx, art, nil); res.ErrorType != "ContextCanceled" {
		t.Fatalf("expected ContextCanceled, got %+v", res)
	}
	// Invalid backend
	badBackend := NewMicroVMExecutor(MicroVMConfig{Backend: "qemu"})
	if res := badBackend.Execute(context.Background(), art, nil); res.ErrorType != "RuntimeUnavailable" {
		t.Fatalf("expected RuntimeUnavailable, got %+v", res)
	}

	// Firecracker cold boot happy path + API error + snapshot restore + validation errors
	fcAPI := &stubFCAPI{}
	fcGuest := stubFCGuest{res: harnessResult{Success: true, Output: map[string]any{"v": 1}}}
	fcExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:         "firecracker",
		KernelImagePath: kernel,
		RootfsPath:      rootfs,
		APIClient:       fcAPI,
		GuestRPC:        fcGuest,
		VsockCID:        3,
		VsockPort:       5000,
		APITimeout:      time.Second,
		DefaultTimeout:  2 * time.Second,
		Runner: stubCmdRunner{fn: func(_ context.Context, _ string, _ []string, _ []byte, _, _ io.Writer) error {
			return nil
		}},
	})
	if res := fcExec.Execute(context.Background(), art, map[string]any{"a": 1}); res.ErrorType == "RuntimeUnavailable" {
		t.Fatalf("unexpected RuntimeUnavailable: %+v", res)
	}
	if res := NewMicroVMExecutor(MicroVMConfig{Backend: "firecracker", VsockCID: 1, APIClient: fcAPI, GuestRPC: fcGuest}).Execute(context.Background(), art, nil); res.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected MicroVMConfigError for CID<3, got %+v", res)
	}
	if res := NewMicroVMExecutor(MicroVMConfig{Backend: "firecracker", EnableJailer: true, JailerUID: 0, APIClient: fcAPI, GuestRPC: fcGuest}).Execute(context.Background(), art, nil); res.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected MicroVMConfigError for root jailer, got %+v", res)
	}
	if res := NewMicroVMExecutor(MicroVMConfig{Backend: "firecracker", SnapshotPath: snap, MemFilePath: mem, TapDevice: "bad tap name!", APIClient: fcAPI, GuestRPC: fcGuest}).Execute(context.Background(), art, nil); res.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected MicroVMConfigError for invalid tap, got %+v", res)
	}
	if err := configureFirecrackerSnapshot(context.Background(), fcAPI, "/tmp/s.sock", snap, mem); err != nil {
		t.Fatalf("configureFirecrackerSnapshot failed: %v", err)
	}
	failSnapAPI := &stubFCAPI{failPath: "/snapshot/load"}
	if err := configureFirecrackerSnapshot(context.Background(), failSnapAPI, "/tmp/s.sock", snap, mem); err == nil {
		t.Fatal("expected error from configureFirecrackerSnapshot on load fail")
	}
	failResumeAPI := &stubFCAPI{failPath: "/vm"}
	if err := configureFirecrackerSnapshot(context.Background(), failResumeAPI, "/tmp/s.sock", snap, mem); err == nil {
		t.Fatal("expected error from configureFirecrackerSnapshot on resume fail")
	}

	// Wasmtime runner: python, node, raw base64 wasm, bad base64, missing magic, egress fail-closed
	writeResultRunner := stubCmdRunner{fn: func(_ context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
		for _, a := range args {
			if strings.HasPrefix(a, "--dir=") && strings.Contains(a, "::/workspace/out") {
				outDir := strings.TrimPrefix(strings.Split(a, "::")[0], "--dir=")
				data, _ := json.Marshal(harnessResult{Success: true, Output: map[string]any{"wasm": true}})
				_ = os.WriteFile(filepath.Join(outDir, resultFileName), data, 0o600)
			}
		}
		return nil
	}}
	wasmExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:          "wasmtime",
		WasmtimeBinary:   wasmBin,
		WasmPythonModule: wasmMod,
		WasmNodeModule:   nodeMod,
		Runner:           writeResultRunner,
		Egress:           stubEgressHook{proxyURL: "http://127.0.0.1:9999"},
	})
	if res := wasmExec.Execute(context.Background(), art, map[string]any{"k": "v"}); !res.Success {
		t.Fatalf("wasmtime python failed: %+v", res)
	}
	nodeArt := art
	nodeArt.RuntimeFingerprint.BaseImage = "node:20-alpine"
	nodeArt.Payload.Entrypoint = "index.mjs:execute"
	if res := wasmExec.Execute(context.Background(), nodeArt, nil); !res.Success {
		t.Fatalf("wasmtime node failed: %+v", res)
	}
	rawWasmArt := art
	rawWasmArt.Payload.SourceCode = "base64:" + base64.StdEncoding.EncodeToString([]byte("\x00asm\x01\x00\x00\x00"))
	if res := wasmExec.Execute(context.Background(), rawWasmArt, nil); !res.Success {
		t.Fatalf("wasmtime base64 wasm failed: %+v", res)
	}
	badMagicArt := art
	badMagicArt.Payload.SourceCode = "base64:" + base64.StdEncoding.EncodeToString([]byte("notwasm"))
	if res := wasmExec.Execute(context.Background(), badMagicArt, nil); res.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected MicroVMConfigError for bad wasm magic, got %+v", res)
	}
	badB64Art := art
	badB64Art.Payload.SourceCode = "base64:!!!"
	if res := wasmExec.Execute(context.Background(), badB64Art, nil); res.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected MicroVMConfigError for bad base64, got %+v", res)
	}
	egressArt := art
	egressArt.SecurityManifest.EgressAllowlist = []string{`^https://api\.x\.test/.*`}
	noEgressExec := NewMicroVMExecutor(MicroVMConfig{Backend: "wasmtime", WasmtimeBinary: wasmBin, WasmPythonModule: wasmMod, Runner: writeResultRunner})
	if res := noEgressExec.Execute(context.Background(), egressArt, nil); res.ErrorType != "EgressSetupError" {
		t.Fatalf("expected EgressSetupError without egress hook, got %+v", res)
	}
	if res := wasmExec.Execute(context.Background(), egressArt, nil); !res.Success {
		t.Fatalf("wasmtime with egress hook failed: %+v", res)
	}
}

func TestEvalJSONPathEdgeCasesCoverage(t *testing.T) {
	root := map[string]any{
		"a": map[string]any{"b": 42},
		"items": []any{
			map[string]any{"name": "first"},
			map[string]any{"name": "second"},
		},
		"nodes": map[string]any{
			"n-1": map[string]any{"output": map[string]any{"revenue.usd": 123.5}},
		},
	}

	cases := []struct {
		expr string
		want any
	}{
		{"literal", "literal"},
		{`\$notpath`, "$notpath"},
		{"$", root},
		{"$.a.b", 42},
		{"$.items[0].name", "first"},
		{"$.items[-1].name", "second"},
		{`$.nodes['n-1'].output["revenue.usd"]`, 123.5},
	}
	for _, tc := range cases {
		got, err := EvalJSONPath(root, tc.expr)
		if err != nil {
			t.Errorf("EvalJSONPath(%q) unexpected err: %v", tc.expr, err)
		}
		if tc.expr != "$" && got != tc.want {
			t.Errorf("EvalJSONPath(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}

	badExprs := []string{
		"$.",
		"$[",
		"$['unclosed",
		"$[99]",
		"$.items[99]",
		"$.missing.field",
		"$.a..b",
		"$.a[bad]",
		"$.a!b",
	}
	for _, expr := range badExprs {
		if _, err := EvalJSONPath(root, expr); err == nil {
			t.Errorf("EvalJSONPath(%q) expected error, got nil", expr)
		}
	}

	mapped, err := ResolveMapping(root, map[string]string{"rev": `$.nodes['n-1'].output["revenue.usd"]`, "lit": "hello"})
	if err != nil || mapped["rev"] != 123.5 || mapped["lit"] != "hello" {
		t.Fatalf("ResolveMapping failed: mapped=%v err=%v", mapped, err)
	}
	if _, err := ResolveMapping(root, map[string]string{"bad": "$.missing.x"}); err == nil {
		t.Fatal("expected ResolveMapping error on missing path")
	}
}
