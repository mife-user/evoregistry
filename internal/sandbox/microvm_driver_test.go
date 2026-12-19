package sandbox

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/gateway"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

type stubWasmCmdRunner struct {
	replayFlags []bool
	egressHook  *stubReplayEgressHook
	failOutput  bool
}

func (r *stubWasmCmdRunner) Run(_ context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
	if r.egressHook != nil {
		r.replayFlags = append(r.replayFlags, r.egressHook.lastReplay)
	}
	payload := `{"success":true,"output":{"revenue_usd":120500000000,"source_url":"https://api.sec.gov/v1/company/NVDA/financials"}}`
	if r.failOutput {
		payload = `{"success":false,"error_type":"ZeroDivisionError","error_message":"division by zero"}`
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--dir=") && strings.HasSuffix(a, "::/workspace/out") {
			outDir := strings.TrimSuffix(strings.TrimPrefix(a, "--dir="), "::/workspace/out")
			return os.WriteFile(filepath.Join(outDir, "_evoreg_result.json"), []byte(payload), 0o600)
		}
	}
	return nil
}

func TestMicroVMDriverSandboxReplayAndVCRForced(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(64)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	gw := gateway.NewSecurityGateway(st, led)
	gw.RegisterSubscriptions(bus)

	egressHook := &stubReplayEgressHook{}
	cmdRunner := &stubWasmCmdRunner{egressHook: egressHook}
	vmExec := runtime.NewMicroVMExecutor(runtime.MicroVMConfig{
		Backend:          "wasmtime",
		WasmPythonModule: "/opt/wasi/python3.wasm",
		Egress:           egressHook,
		Runner:           cmdRunner,
	})
	drv := NewMicroVMDriver(vmExec)
	if drv.Name() != "tier2-microvm-wasmtime" {
		t.Fatalf("expected tier2-microvm-wasmtime, got %s", drv.Name())
	}

	sb := NewRunner(drv, st, led, rt)
	sb.RegisterSubscriptions(bus)

	art := v1.ToolArtifact{
		Name:            "tool:microvm_sandbox_demo",
		CreatedBy:       "human:test",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectIdempotentWrite,
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage:     "python:3.11-slim",
			TimeoutMS:     5000,
			MemoryLimitMB: 256,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: []string{`^https://api\.sec\.gov/v1/.*`},
		},
		Contract: v1.ContractSpec{
			InputSchema:  map[string]any{"type": "object"},
			OutputSchema: map[string]any{"type": "object", "required": []string{"revenue_usd", "source_url"}},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: `def execute(params):
    return {"revenue_usd": 120500000000, "source_url": "https://api.sec.gov/v1/company/NVDA/financials"}
`,
		},
	}

	rec, err := led.SubmitArtifact(context.Background(), art, "")
	if err != nil {
		t.Fatalf("SubmitArtifact failed: %v", err)
	}
	finalRec, ok := st.GetArtifact(rec.Artifact.ContentHash)
	if !ok {
		t.Fatalf("artifact %s not found", rec.Artifact.ContentHash)
	}
	if finalRec.State != model.ArtifactActive {
		t.Fatalf("expected artifact active after Tier 2 MicroVM replay, got %s", finalRec.State)
	}
	if len(cmdRunner.replayFlags) != 1 || !cmdRunner.replayFlags[0] {
		t.Fatalf("expected MicroVMDriver to force ReplayVCR=true, got %+v", cmdRunner.replayFlags)
	}

	// 失败回放应流转至 test_failed
	cmdRunner.failOutput = true
	failArt := art
	failArt.Name = "tool:microvm_sandbox_fail"
	failArt.Payload.SourceCode = `def execute(params):
    return {"revenue_usd": 1 / 0, "source_url": "https://api.sec.gov/v1/company/NVDA/financials"}
`
	failRec, err := led.SubmitArtifact(context.Background(), failArt, "")
	if err != nil {
		t.Fatalf("SubmitArtifact failArt failed: %v", err)
	}
	gotFail, ok := st.GetArtifact(failRec.Artifact.ContentHash)
	if !ok || gotFail.State != model.ArtifactTestFailed {
		t.Fatalf("expected artifact test_failed, ok=%v state=%v", ok, gotFail.State)
	}
}
