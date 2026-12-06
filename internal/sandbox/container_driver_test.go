package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/egress"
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

type failingCmdRunner struct{}

func (failingCmdRunner) Run(_ context.Context, _ string, args []string, _ []byte, _, _ io.Writer) error {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "--mount" && strings.Contains(args[i+1], "target=/workspace/out") {
			for _, part := range strings.Split(args[i+1], ",") {
				if strings.HasPrefix(part, "source=") {
					outDir := strings.TrimPrefix(part, "source=")
					raw, _ := json.Marshal(map[string]any{
						"success":       false,
						"error_type":    "KeyError",
						"error_message": "'annual_revenue'",
					})
					_ = os.WriteFile(filepath.Join(outDir, "_evoreg_result.json"), raw, 0o600)
					return errors.New("exit status 1")
				}
			}
		}
	}
	return errors.New("exit status 1")
}

type realProxyEgressHook struct {
	proxy *egress.TransparentProxy
}

func (h *realProxyEgressHook) Prepare(artifact v1.ToolArtifact, replayVCR bool) (*runtime.EgressSession, error) {
	id, u, err := h.proxy.StartSession(artifact, replayVCR)
	if err != nil {
		return nil, err
	}
	return &runtime.EgressSession{
		ProxyURL: u,
		Finish: func() runtime.EgressSummary {
			s := h.proxy.EndSession(id)
			return runtime.EgressSummary{LastExchange: s.LastExchange, BlockedError: s.BlockedError}
		},
	}, nil
}

func TestContainerDriverFailureAndNilSafetyWithTransparentProxy(t *testing.T) {
	// 1. NewContainerDriver(nil) 不 panic
	nilDrv := NewContainerDriver(nil)
	if nilDrv.Name() == "" {
		t.Fatal("expected non-empty driver name for NewContainerDriver(nil)")
	}

	// 2. 联动真实 TransparentProxy，验证容器回放失败正确签发 ArtifactTestFailed
	vcr := egress.NewVCRStore()
	proxy := egress.NewTransparentProxy(vcr)
	if err := proxy.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer proxy.Close(context.Background())

	st, _ := store.NewMemoryWALStore("")
	bus := events.NewMemoryBus(64)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	gw := gateway.NewSecurityGateway(st, led)
	gw.RegisterSubscriptions(bus)

	ctrExec := runtime.NewContainerExecutor(runtime.ContainerConfig{
		Engine: "docker",
		Egress: &realProxyEgressHook{proxy: proxy},
		Runner: failingCmdRunner{},
	})
	sb := NewRunner(NewContainerDriver(ctrExec), st, led, rt)
	sb.RegisterSubscriptions(bus)

	art := v1.ToolArtifact{
		Name:            "tool:ctr_fail_sandbox",
		CreatedBy:       "human:test",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectIdempotentWrite,
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: []string{`^https://api\.sec\.gov/.*`},
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: "def execute(p): return {'revenue_usd': 1}",
		},
	}
	rec, err := led.SubmitArtifact(context.Background(), art, "")
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != model.ArtifactTestFailed {
		t.Fatalf("expected ArtifactTestFailed on container replay failure, got %s", rec.State)
	}
	atts := led.ListAttestations(rec.Artifact.ContentHash)
	if len(atts) != 2 || atts[1].Verdict != "failed" || atts[1].Details["driver"] != "tier1-container-docker" {
		t.Fatalf("expected failed sandbox attestation with container driver, got %+v", atts)
	}
}

type schemaTestExecutor struct {
	out map[string]any
}

func (e schemaTestExecutor) Execute(_ context.Context, _ v1.ToolArtifact, _ map[string]any) runtime.ExecutionResult {
	return runtime.ExecutionResult{Success: true, Output: e.out, DurationMS: 2}
}

func TestSandboxOutputSchemaStrictDraft202012Validation(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(32)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	gw := gateway.NewSecurityGateway(st, led)
	gw.RegisterSubscriptions(bus)

	// 注册必填键齐全、但违反类型与边界约束（revenue_usd 应为 number>=0，实际输出负数；且多出未声明字段 extra）的制品
	badOutExec := schemaTestExecutor{out: map[string]any{"revenue_usd": -10.0, "source_url": "https://sec.gov/ok", "extra": 1}}
	sb := NewRunner(NewLocalDriver(badOutExec), st, led, rt)
	sb.RegisterSubscriptions(bus)

	art := v1.ToolArtifact{
		Name:            "tool:strict_out",
		CreatedBy:       "human:test",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Contract: v1.ContractSpec{
			OutputSchema: map[string]any{
				"type":     "object",
				"required": []string{"revenue_usd", "source_url"},
				"properties": map[string]any{
					"revenue_usd": map[string]any{"type": "number", "minimum": 0},
					"source_url":  map[string]any{"type": "string", "format": "uri"},
				},
				"additionalProperties": false,
			},
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	rec, err := led.SubmitArtifact(context.Background(), art, "")
	if err != nil {
		t.Fatalf("SubmitArtifact failed: %v", err)
	}
	if rec.State != model.ArtifactTestFailed {
		t.Fatalf("expected ArtifactTestFailed when output violates strict schema despite required keys present, got %s", rec.State)
	}
	atts := led.ListAttestations(rec.Artifact.ContentHash)
	if len(atts) < 2 || atts[1].Verdict != "failed" || !strings.Contains(atts[1].Summary, "output contract violation") {
		t.Fatalf("expected output contract violation attestation, got %+v", atts)
	}

	// 允许 null 的 OutputSchema 在 execRes.Output == nil 时应通过校验
	nullOutExec := schemaTestExecutor{out: nil}
	busNull := events.NewMemoryBus(16)
	ledNull := ledger.NewService(st, busNull)
	gwNull := gateway.NewSecurityGateway(st, ledNull)
	gwNull.RegisterSubscriptions(busNull)
	sbNull := NewRunner(NewLocalDriver(nullOutExec), st, ledNull, rt)
	sbNull.RegisterSubscriptions(busNull)

	nullArt := v1.ToolArtifact{
		Name:            "tool:null_out",
		CreatedBy:       "human:test",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Contract:        v1.ContractSpec{OutputSchema: map[string]any{"type": "null"}},
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return None"},
	}
	nullRec, err := ledNull.SubmitArtifact(context.Background(), nullArt, "")
	if err != nil {
		t.Fatalf("SubmitArtifact null output schema failed: %v", err)
	}
	if nullRec.State != model.ArtifactActive {
		t.Fatalf("expected ArtifactActive when OutputSchema is type:null and Output is nil, got %s", nullRec.State)
	}
}
