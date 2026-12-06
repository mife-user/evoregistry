package sandbox

import (
	"context"
	"encoding/json"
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

type stubCmdRunner struct {
	replayFlags []bool
	egressHook  *stubReplayEgressHook
}

func (r *stubCmdRunner) Run(_ context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
	if r.egressHook != nil {
		r.replayFlags = append(r.replayFlags, r.egressHook.lastReplay)
	}
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "--mount" && strings.Contains(args[i+1], "target=/workspace/out") {
			for _, part := range strings.Split(args[i+1], ",") {
				if strings.HasPrefix(part, "source=") {
					outDir := strings.TrimPrefix(part, "source=")
					raw, _ := json.Marshal(map[string]any{
						"success": true,
						"output": map[string]any{
							"revenue_usd": 120500000000.0,
							"source_url":  "https://api.sec.gov/v1/company/NVDA/financials",
						},
					})
					return os.WriteFile(filepath.Join(outDir, "_evoreg_result.json"), raw, 0o600)
				}
			}
		}
	}
	return nil
}

type stubReplayEgressHook struct {
	lastReplay bool
}

func (h *stubReplayEgressHook) Prepare(_ v1.ToolArtifact, replayVCR bool) (*runtime.EgressSession, error) {
	h.lastReplay = replayVCR
	return &runtime.EgressSession{
		ProxyURL: "http://evoreg:vcr1@127.0.0.1:18888",
		NoProxy:  "localhost",
		Finish:   func() runtime.EgressSummary { return runtime.EgressSummary{} },
	}, nil
}

func TestContainerDriverSandboxReplayAndAttestation(t *testing.T) {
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
	cmdRunner := &stubCmdRunner{egressHook: egressHook}
	ctrExec := runtime.NewContainerExecutor(runtime.ContainerConfig{
		Engine: "docker",
		Egress: egressHook,
		Runner: cmdRunner,
	})
	drv := NewContainerDriver(ctrExec)
	if drv.Name() != "tier1-container-docker" {
		t.Fatalf("expected tier1-container-docker driver name, got %s", drv.Name())
	}

	sb := NewRunner(drv, st, led, rt)
	sb.RegisterSubscriptions(bus)

	art := v1.ToolArtifact{
		Name:            "tool:ctr_sandbox_demo",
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
    return {"revenue_usd": 1, "source_url": "https://api.sec.gov/v1/company/NVDA/financials"}
`,
		},
	}

	rec, err := led.SubmitArtifact(context.Background(), art, "")
	if err != nil {
		t.Fatalf("SubmitArtifact failed: %v", err)
	}
	if rec.State != model.ArtifactActive {
		t.Fatalf("expected artifact active after container sandbox replay, got %s", rec.State)
	}
	if len(cmdRunner.replayFlags) != 1 || !cmdRunner.replayFlags[0] {
		t.Fatalf("expected ContainerDriver to enforce replayVCR=true, got %+v", cmdRunner.replayFlags)
	}

	atts := led.ListAttestations(rec.Artifact.ContentHash)
	if len(atts) != 2 {
		t.Fatalf("expected 2 attestations (gateway + sandbox), got %d", len(atts))
	}
	if atts[1].Stage != "sandbox_runner" || atts[1].Details["driver"] != "tier1-container-docker" {
		t.Fatalf("expected sandbox attestation with tier1-container-docker driver, got %+v", atts[1])
	}
}
