package runtime

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

type apiCallRecord struct {
	SockPath string
	Method   string
	Path     string
	Body     map[string]any
}

type fakeFirecrackerAPIClient struct {
	mu    sync.Mutex
	calls []apiCallRecord
	errOn map[string]error
}

func (c *fakeFirecrackerAPIClient) Do(_ context.Context, sockPath, method, path string, body any) error {
	var bodyMap map[string]any
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		_ = json.Unmarshal(raw, &bodyMap)
	}
	c.mu.Lock()
	c.calls = append(c.calls, apiCallRecord{
		SockPath: sockPath,
		Method:   method,
		Path:     path,
		Body:     bodyMap,
	})
	var retErr error
	if c.errOn != nil {
		retErr = c.errOn[method+" "+path]
	}
	c.mu.Unlock()
	return retErr
}

func (c *fakeFirecrackerAPIClient) snapshotCalls() []apiCallRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]apiCallRecord, len(c.calls))
	copy(cp, c.calls)
	return cp
}

type fakeGuestRPC struct {
	mu      sync.Mutex
	lastReq MicroVMGuestRequest
	fn      func(ctx context.Context, vsockPath string, port uint32, req MicroVMGuestRequest) (harnessResult, error)
}

func (g *fakeGuestRPC) Invoke(ctx context.Context, vsockPath string, port uint32, req MicroVMGuestRequest) (harnessResult, error) {
	g.mu.Lock()
	g.lastReq = req
	fn := g.fn
	g.mu.Unlock()
	if fn != nil {
		return fn(ctx, vsockPath, port, req)
	}
	return harnessResult{
		Success: true,
		Output:  map[string]any{"ok": true},
	}, nil
}

type fakeWasmRunner struct {
	mu         sync.Mutex
	lastBin    string
	lastArgs   []string
	resultJSON []byte
	stdoutText string
	stderrText string
	runErr     error
	delay      time.Duration
}

func (r *fakeWasmRunner) Run(ctx context.Context, name string, args []string, _ []byte, stdout, stderr io.Writer) error {
	r.mu.Lock()
	r.lastBin = name
	r.lastArgs = append([]string(nil), args...)
	resJSON := r.resultJSON
	stdoutText := r.stdoutText
	stderrText := r.stderrText
	runErr := r.runErr
	delay := r.delay
	r.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if stdoutText != "" && stdout != nil {
		_, _ = io.WriteString(stdout, stdoutText)
	}
	if stderrText != "" && stderr != nil {
		_, _ = io.WriteString(stderr, stderrText)
	}
	if resJSON != nil {
		for _, a := range args {
			if strings.HasPrefix(a, "--dir=") && strings.HasSuffix(a, "::/workspace/out") {
				outDir := strings.TrimSuffix(strings.TrimPrefix(a, "--dir="), "::/workspace/out")
				if err := os.WriteFile(filepath.Join(outDir, resultFileName), resJSON, 0o600); err != nil {
					return err
				}
			}
		}
	}
	return runErr
}

type mockMicroVMEgressHook struct {
	mu          sync.Mutex
	proxyURL    string
	noProxy     string
	blockedErr  string
	prepareErr  error
	lastReplay  bool
	finishCount int
}

func (h *mockMicroVMEgressHook) Prepare(_ v1.ToolArtifact, replayVCR bool) (*EgressSession, error) {
	h.mu.Lock()
	h.lastReplay = replayVCR
	prepErr := h.prepareErr
	proxyURL := h.proxyURL
	noProxy := h.noProxy
	blocked := h.blockedErr
	h.mu.Unlock()

	if prepErr != nil {
		return nil, prepErr
	}
	if proxyURL == "" {
		proxyURL = "http://evoreg:tok@127.0.0.1:18081"
	}
	return &EgressSession{
		ProxyURL: proxyURL,
		NoProxy:  noProxy,
		Finish: func() EgressSummary {
			h.mu.Lock()
			h.finishCount++
			h.mu.Unlock()
			return EgressSummary{BlockedError: blocked}
		},
	}, nil
}

func sampleMicroVMArtifact(allowlist []string) v1.ToolArtifact {
	return v1.ToolArtifact{
		Name: "tool:microvm_demo",
		RuntimeFingerprint: v1.RuntimeFingerprint{
			BaseImage:     "python:3.11-slim",
			TimeoutMS:     5000,
			MemoryLimitMB: 256,
		},
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: allowlist,
		},
		Payload: v1.ToolPayload{
			Entrypoint: "main:execute",
			SourceCode: "def execute(params):\n    return {'ok': True}\n",
		},
	}
}

func TestMicroVMFirecrackerColdBootWithoutNetwork(t *testing.T) {
	api := &fakeFirecrackerAPIClient{}
	rpc := &fakeGuestRPC{
		fn: func(_ context.Context, _ string, port uint32, req MicroVMGuestRequest) (harnessResult, error) {
			if port != 5000 {
				t.Errorf("expected default vsock port 5000, got %d", port)
			}
			if req.Language != "python" || req.Module != "main" || req.Function != "execute" {
				t.Errorf("unexpected guest request: %+v", req)
			}
			if _, hasProxy := req.Env["HTTP_PROXY"]; hasProxy {
				t.Errorf("expected no HTTP_PROXY without egress_allowlist, got %+v", req.Env)
			}
			return harnessResult{Success: true, Output: map[string]any{"answer": 42}}, nil
		},
	}
	exec := NewMicroVMExecutor(MicroVMConfig{
		Backend:         "firecracker",
		KernelImagePath: "/var/lib/evoreg/vmlinux",
		RootfsPath:      "/var/lib/evoreg/rootfs.ext4",
		APIClient:       api,
		GuestRPC:        rpc,
	})

	res := exec.Execute(context.Background(), sampleMicroVMArtifact(nil), map[string]any{"ticker": "NVDA"})
	if !res.Success || res.Output["answer"] != 42 {
		t.Fatalf("unexpected execution result: %+v", res)
	}

	calls := api.snapshotCalls()
	var gotPaths []string
	for _, c := range calls {
		gotPaths = append(gotPaths, c.Method+" "+c.Path)
		if strings.Contains(c.Path, "network-interfaces") {
			t.Fatalf("must not attach network interface without egress_allowlist: %+v", c)
		}
		if c.Path == "/drives/rootfs" {
			if ro, _ := c.Body["is_read_only"].(bool); !ro {
				t.Fatalf("expected rootfs mounted read-only, got %+v", c.Body)
			}
		}
		if c.Path == "/machine-config" {
			if mem, _ := c.Body["mem_size_mib"].(float64); mem != 256 {
				t.Fatalf("expected artifact memory limit 256 MiB, got %+v", c.Body)
			}
		}
	}
	wantPrefix := []string{
		"PUT /machine-config",
		"PUT /boot-source",
		"PUT /drives/rootfs",
		"PUT /vsock",
		"PUT /actions",
	}
	if len(gotPaths) < len(wantPrefix) {
		t.Fatalf("expected at least %d API calls, got %v", len(wantPrefix), gotPaths)
	}
	for i, w := range wantPrefix {
		if gotPaths[i] != w {
			t.Fatalf("API call[%d]: want %q, got %q (all=%v)", i, w, gotPaths[i], gotPaths)
		}
	}
	last := calls[len(calls)-1]
	if last.Path != "/actions" || last.Body["action_type"] != "SendCtrlAltDel" {
		t.Fatalf("expected final SendCtrlAltDel shutdown, got %+v", last)
	}
}

func TestMicroVMFirecrackerSnapshotRestoreUnder500ms(t *testing.T) {
	api := &fakeFirecrackerAPIClient{}
	rpc := &fakeGuestRPC{}
	exec := NewMicroVMExecutor(MicroVMConfig{
		Backend:      "firecracker",
		SnapshotPath: "/var/lib/evoreg/vm.snap",
		MemFilePath:  "/var/lib/evoreg/vm.mem",
		APIClient:    api,
		GuestRPC:     rpc,
	})

	start := time.Now()
	res := exec.Execute(context.Background(), sampleMicroVMArtifact(nil), map[string]any{"x": 1})
	elapsed := time.Since(start)
	if !res.Success {
		t.Fatalf("snapshot restore failed: %+v", res)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("expected snapshot restore < 500ms, got %s", elapsed)
	}
	calls := api.snapshotCalls()
	if len(calls) < 2 || calls[0].Method != "PUT" || calls[0].Path != "/snapshot/load" || calls[1].Method != "PATCH" || calls[1].Path != "/vm" {
		t.Fatalf("unexpected snapshot restore API sequence: %+v", calls)
	}
	if calls[1].Body["state"] != "Resumed" {
		t.Fatalf("expected PATCH /vm state=Resumed, got %+v", calls[1].Body)
	}
}

func TestMicroVMFirecrackerEgressFailClosedAndPolicyViolation(t *testing.T) {
	art := sampleMicroVMArtifact([]string{`^https://api\.sec\.gov/v1/.*`})
	api := &fakeFirecrackerAPIClient{}
	rpc := &fakeGuestRPC{}

	// 1. 有 allowlist 但未配置 EgressHook -> fail-closed
	noHookExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:         "firecracker",
		KernelImagePath: "/var/lib/evoreg/vmlinux",
		RootfsPath:      "/var/lib/evoreg/rootfs.ext4",
		APIClient:       api,
		GuestRPC:        rpc,
	})
	res := noHookExec.Execute(context.Background(), art, nil)
	if res.Success || res.ErrorType != "EgressSetupError" {
		t.Fatalf("expected EgressSetupError fail-closed, got %+v", res)
	}

	// 2. RequireTapNetwork 且无 TapDevice -> MicroVMConfigError
	hook := &mockMicroVMEgressHook{}
	noTapExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:           "firecracker",
		KernelImagePath:   "/var/lib/evoreg/vmlinux",
		RootfsPath:        "/var/lib/evoreg/rootfs.ext4",
		RequireTapNetwork: true,
		Egress:            hook,
		APIClient:         api,
		GuestRPC:          rpc,
	})
	res = noTapExec.Execute(context.Background(), art, nil)
	if res.Success || res.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected MicroVMConfigError without tap device, got %+v", res)
	}

	// 3. 合法 TAP + EgressHook -> 挂载 eth0 并重写 ProxyHost
	hook = &mockMicroVMEgressHook{
		proxyURL: "http://evoreg:secret@127.0.0.1:18081",
		noProxy:  "localhost",
	}
	netExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:         "firecracker",
		KernelImagePath: "/var/lib/evoreg/vmlinux",
		RootfsPath:      "/var/lib/evoreg/rootfs.ext4",
		TapDevice:       "tap0",
		ProxyHost:       "172.16.0.1",
		Egress:          hook,
		APIClient:       api,
		GuestRPC:        rpc,
	}).WithReplayVCR(true)
	res = netExec.Execute(context.Background(), art, nil)
	if !res.Success {
		t.Fatalf("expected success with valid egress config, got %+v", res)
	}
	if !hook.lastReplay || hook.finishCount != 1 {
		t.Fatalf("expected replay=true and finishCount=1, got replay=%v finish=%d", hook.lastReplay, hook.finishCount)
	}
	if gotProxy := rpc.lastReq.Env["HTTP_PROXY"]; gotProxy != "http://evoreg:secret@172.16.0.1:18081" {
		t.Fatalf("expected rewritten proxy host, got %q", gotProxy)
	}
	sawEth0 := false
	for _, c := range api.snapshotCalls() {
		if c.Path == "/network-interfaces/eth0" {
			sawEth0 = true
		}
	}
	if !sawEth0 {
		t.Fatal("expected PUT /network-interfaces/eth0 when tap device is configured")
	}

	// 4. Egress 拦截优先返回 EgressPolicyViolation
	blockedHook := &mockMicroVMEgressHook{blockedErr: "blocked outbound to https://evil.example"}
	blockedExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:         "firecracker",
		KernelImagePath: "/var/lib/evoreg/vmlinux",
		RootfsPath:      "/var/lib/evoreg/rootfs.ext4",
		TapDevice:       "tap0",
		Egress:          blockedHook,
		APIClient:       api,
		GuestRPC:        rpc,
	})
	res = blockedExec.Execute(context.Background(), art, nil)
	if res.Success || res.ErrorType != "EgressPolicyViolation" {
		t.Fatalf("expected EgressPolicyViolation, got %+v", res)
	}
}

func TestMicroVMFirecrackerTimeoutAndValidation(t *testing.T) {
	api := &fakeFirecrackerAPIClient{}
	slowRPC := &fakeGuestRPC{
		fn: func(ctx context.Context, _ string, _ uint32, _ MicroVMGuestRequest) (harnessResult, error) {
			<-ctx.Done()
			return harnessResult{}, ctx.Err()
		},
	}
	art := sampleMicroVMArtifact(nil)
	art.RuntimeFingerprint.TimeoutMS = 50
	timeoutExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:         "firecracker",
		KernelImagePath: "/var/lib/evoreg/vmlinux",
		RootfsPath:      "/var/lib/evoreg/rootfs.ext4",
		APIClient:       api,
		GuestRPC:        slowRPC,
	})
	res := timeoutExec.Execute(context.Background(), art, nil)
	if res.Success || res.ErrorType != "TimeoutError" {
		t.Fatalf("expected TimeoutError, got %+v", res)
	}

	// 参数注入与安全校验
	invalidCases := []struct {
		name string
		cfg  MicroVMConfig
	}{
		{
			name: "invalid tap device",
			cfg: MicroVMConfig{
				Backend:         "firecracker",
				KernelImagePath: "/k",
				RootfsPath:      "/r",
				TapDevice:       "tap0;rm",
				APIClient:       api,
				GuestRPC:        slowRPC,
			},
		},
		{
			name: "invalid mac",
			cfg: MicroVMConfig{
				Backend:         "firecracker",
				KernelImagePath: "/k",
				RootfsPath:      "/r",
				GuestMAC:        "not-a-mac",
				APIClient:       api,
				GuestRPC:        slowRPC,
			},
		},
		{
			name: "flag injection path",
			cfg: MicroVMConfig{
				Backend:         "firecracker",
				KernelImagePath: "--evil",
				RootfsPath:      "/r",
				APIClient:       api,
				GuestRPC:        slowRPC,
			},
		},
		{
			name: "jailer root uid",
			cfg: MicroVMConfig{
				Backend:         "firecracker",
				EnableJailer:    true,
				JailerUID:       0,
				JailerGID:       1000,
				ChrootBaseDir:   "/srv/jailer",
				KernelImagePath: "/k",
				RootfsPath:      "/r",
				APIClient:       api,
				GuestRPC:        slowRPC,
			},
		},
		{
			name: "invalid vsock cid",
			cfg: MicroVMConfig{
				Backend:         "firecracker",
				VsockCID:        2,
				KernelImagePath: "/k",
				RootfsPath:      "/r",
				APIClient:       api,
				GuestRPC:        slowRPC,
			},
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			exec := NewMicroVMExecutor(tc.cfg)
			r := exec.Execute(context.Background(), sampleMicroVMArtifact(nil), nil)
			if r.Success || r.ErrorType != "MicroVMConfigError" {
				t.Fatalf("case %s: expected MicroVMConfigError, got %+v", tc.name, r)
			}
		})
	}

	// ProxyHost 边界校验：支持 IPv6 ::1 与 [::1]，拒绝含 '/' 的非法主机名
	if !isValidProxyHost("::1") || !isValidProxyHost("[::1]") || !isValidProxyHost("172.16.0.1") || !isValidProxyHost("host.docker.internal") {
		t.Fatal("expected valid IPv6/IPv4/hostname proxy hosts to pass validation")
	}
	if isValidProxyHost("172.16.0.1/evil") || isValidProxyHost("") || isValidProxyHost("-bad") {
		t.Fatal("expected malformed proxy hosts to be rejected")
	}

	// snapshotMode 缺少 MemFilePath 应报错
	partialSnapExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:      "firecracker",
		SnapshotPath: "/var/lib/evoreg/vm.snap",
		APIClient:    api,
		GuestRPC:     slowRPC,
	})
	if r := partialSnapExec.Execute(context.Background(), sampleMicroVMArtifact(nil), nil); r.Success || r.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected MicroVMConfigError for partial snapshot config, got %+v", r)
	}

	// snapshotMode + egress_allowlist 但无 TapDevice 应 Fail-Closed
	snapNetExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:      "firecracker",
		SnapshotPath: "/var/lib/evoreg/vm.snap",
		MemFilePath:  "/var/lib/evoreg/vm.mem",
		Egress:       &mockMicroVMEgressHook{},
		APIClient:    api,
		GuestRPC:     slowRPC,
	})
	if r := snapNetExec.Execute(context.Background(), sampleMicroVMArtifact([]string{`^https://api\.sec\.gov/.*`}), nil); r.Success || r.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected MicroVMConfigError for snapshot restore with allowlist and no tap, got %+v", r)
	}

	// auto 不可用但配置了 Wasm 模块时 BackendName 应回退为 wasmtime，否则 unavailable
	autoWasm := NewMicroVMExecutor(MicroVMConfig{Backend: "auto", WasmPythonModule: "/opt/wasi/py.wasm"})
	if autoWasm.BackendName() == "" {
		t.Fatal("expected non-empty BackendName")
	}
	// Jailer 启用且未注入 mock 客户端时应 Fail-Closed 拒绝真实 chroot 启动
	liveJailer := NewMicroVMExecutor(MicroVMConfig{
		Backend:         "firecracker",
		EnableJailer:    true,
		JailerUID:       1000,
		JailerGID:       1000,
		JailerBinary:    "/usr/bin/jailer",
		ChrootBaseDir:   "/srv/jailer",
		KernelImagePath: "/var/lib/evoreg/vmlinux",
		RootfsPath:      "/var/lib/evoreg/rootfs.ext4",
		Runner:          &fakeWasmRunner{},
	})
	if r := liveJailer.Execute(context.Background(), sampleMicroVMArtifact(nil), nil); r.Success || r.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected live jailer launch fail-closed with MicroVMConfigError, got %+v", r)
	}
}

func TestUnixFirecrackerClientAndVsockGuestRPC(t *testing.T) {
	dir := t.TempDir()
	apiSock := filepath.Join(dir, "fc.sock")
	ln, err := net.Listen("unix", apiSock)
	if err != nil {
		t.Skipf("AF_UNIX unavailable in this environment: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && r.URL.Path == "/machine-config" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"fault_message":"bad path"}`)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	client := newUnixFirecrackerClient(2 * time.Second)
	if err := client.Do(context.Background(), apiSock, http.MethodPut, "/machine-config", map[string]any{"vcpu_count": 1}); err != nil {
		t.Fatalf("unixFirecrackerClient PUT /machine-config failed: %v", err)
	}
	if err := client.Do(context.Background(), apiSock, http.MethodGet, "/unknown", nil); err == nil {
		t.Fatal("expected error for non-2xx Firecracker API response")
	}

	// 测试 vsockGuestRPC 握手与 JSON 交换
	vsockPath := filepath.Join(dir, "vsock.sock")
	vln, err := net.Listen("unix", vsockPath)
	if err != nil {
		t.Fatalf("listen vsock unix failed: %v", err)
	}
	defer vln.Close()

	go func() {
		conn, err := vln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "CONNECT 5000" {
			return
		}
		_, _ = io.WriteString(conn, "OK 10001\n")
		reqLine, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req MicroVMGuestRequest
		if json.Unmarshal(reqLine, &req) != nil {
			return
		}
		resp, _ := json.Marshal(harnessResult{
			Success: true,
			Output:  map[string]any{"echo_func": req.Function},
		})
		_, _ = conn.Write(append(resp, '\n'))
	}()

	rpc := newVsockGuestRPC()
	parsed, err := rpc.Invoke(context.Background(), vsockPath, 5000, MicroVMGuestRequest{
		VMID:     "evovm-test",
		Function: "execute",
		Input:    map[string]any{"k": "v"},
	})
	if err != nil {
		t.Fatalf("vsockGuestRPC Invoke failed: %v", err)
	}
	if !parsed.Success || parsed.Output["echo_func"] != "execute" {
		t.Fatalf("unexpected vsock result: %+v", parsed)
	}
}

func TestMicroVMWasmtimeBackend(t *testing.T) {
	// 1. base64 .wasm 载荷，无 allowlist 时不得启用 -S http=y
	wasmBytes := []byte("\x00asm\x01\x00\x00\x00")
	runner := &fakeWasmRunner{
		resultJSON: []byte(`{"success":true,"output":{"sum":7}}`),
	}
	art := sampleMicroVMArtifact(nil)
	art.Payload.SourceCode = wasmBase64Prefix + base64.StdEncoding.EncodeToString(wasmBytes)

	exec := NewMicroVMExecutor(MicroVMConfig{
		Backend:       "wasmtime",
		WasmFuelLimit: 5000000,
		Runner:        runner,
	})
	if exec.BackendName() != "wasmtime" {
		t.Fatalf("expected wasmtime backend, got %s", exec.BackendName())
	}
	res := exec.Execute(context.Background(), art, map[string]any{"a": 3, "b": 4})
	if !res.Success || res.Output["sum"] != float64(7) {
		t.Fatalf("unexpected wasmtime result: %+v", res)
	}
	joined := strings.Join(runner.lastArgs, " ")
	if !strings.Contains(joined, "--fuel=5000000") || strings.Contains(joined, "http=y") {
		t.Fatalf("unexpected wasmtime args: %s", joined)
	}

	// 2. Python WASI 运行时 + EgressAllowlist
	hook := &mockMicroVMEgressHook{proxyURL: "http://evoreg:v@127.0.0.1:18082"}
	pyRunner := &fakeWasmRunner{
		resultJSON: []byte(`{"success":true,"output":{"revenue_usd":100}}`),
	}
	pyArt := sampleMicroVMArtifact([]string{`^https://api\.sec\.gov/.*`})
	pyExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:          "wasmtime",
		WasmPythonModule: "/opt/wasi/python3.wasm",
		Egress:           hook,
		Runner:           pyRunner,
	})
	res = pyExec.Execute(context.Background(), pyArt, nil)
	if !res.Success || res.Output["revenue_usd"] != float64(100) {
		t.Fatalf("unexpected python wasi result: %+v", res)
	}
	pyJoined := strings.Join(pyRunner.lastArgs, " ")
	if !strings.Contains(pyJoined, "http=y") || !strings.Contains(pyJoined, "HTTP_PROXY=http://evoreg:v@127.0.0.1:18082") {
		t.Fatalf("expected egress proxy flags in wasmtime args: %s", pyJoined)
	}

	// 3. 非法 base64 wasm 魔数应拒绝
	badArt := sampleMicroVMArtifact(nil)
	badArt.Payload.SourceCode = wasmBase64Prefix + base64.StdEncoding.EncodeToString([]byte("not-wasm"))
	res = exec.Execute(context.Background(), badArt, nil)
	if res.Success || res.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected MicroVMConfigError for invalid wasm magic, got %+v", res)
	}

	// 4. Wasmtime 无结构化文件时支持纯 .wasm stdout JSON
	stdoutRunner := &fakeWasmRunner{stdoutText: `{"ok":true,"mode":"stdout"}`}
	stdoutExec := NewMicroVMExecutor(MicroVMConfig{
		Backend: "wasmtime",
		Runner:  stdoutRunner,
	})
	res = stdoutExec.Execute(context.Background(), art, nil)
	if !res.Success || res.Output["mode"] != "stdout" {
		t.Fatalf("expected stdout JSON fallback success, got %+v", res)
	}

	// 5. EgressHook Prepare 返回错误 -> EgressSetupError
	errHook := &mockMicroVMEgressHook{prepareErr: errors.New("proxy unavailable")}
	errExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:          "wasmtime",
		WasmPythonModule: "/opt/wasi/python3.wasm",
		Egress:           errHook,
		Runner:           pyRunner,
	})
	res = errExec.Execute(context.Background(), pyArt, nil)
	if res.Success || res.ErrorType != "EgressSetupError" {
		t.Fatalf("expected EgressSetupError, got %+v", res)
	}

	// 6. 超大 Wasm base64 载荷必须拒绝
	bigArt := art
	bigArt.Payload.SourceCode = wasmBase64Prefix + strings.Repeat("A", base64.StdEncoding.EncodedLen(maxWasmPayloadBytes)+16)
	bigExec := NewMicroVMExecutor(MicroVMConfig{Backend: "wasmtime", Runner: pyRunner})
	if r := bigExec.Execute(context.Background(), bigArt, nil); r.Success || r.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected oversized wasm rejected, got %+v", r)
	}

	// 7. 无出向白名单时禁止恢复自带 TAP 网卡的 Firecracker 快照
	netSnapExec := NewMicroVMExecutor(MicroVMConfig{
		Backend:      "firecracker",
		SnapshotPath: "/var/lib/evoreg/vm.snap",
		MemFilePath:  "/var/lib/evoreg/vm.mem",
		TapDevice:    "tap0",
		APIClient:    &fakeFirecrackerAPIClient{},
		GuestRPC:     &fakeGuestRPC{},
	})
	if r := netSnapExec.Execute(context.Background(), sampleMicroVMArtifact(nil), nil); r.Success || r.ErrorType != "MicroVMConfigError" {
		t.Fatalf("expected networked snapshot blocked when egress allowlist empty, got %+v", r)
	}

	// 8. waitForSocket 遇到 procDone 早退广播时必须立即返回且不消费丢弃退出信号
	doneCh := make(chan struct{})
	close(doneCh)
	startWait := time.Now()
	err := waitForSocket(context.Background(), filepath.Join(t.TempDir(), "missing.sock"), time.Second, doneCh, func() error {
		return errors.New("boom")
	})
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected immediate exit error from waitForSocket, got %v", err)
	}
	waitProcessExit(doneCh)
	if time.Since(startWait) > 500*time.Millisecond {
		t.Fatalf("expected broadcast doneCh to prevent waitProcessExit stall, took %s", time.Since(startWait))
	}
}

func BenchmarkMicroVMSnapshotRestore(b *testing.B) {
	api := &fakeFirecrackerAPIClient{}
	rpc := &fakeGuestRPC{}
	exec := NewMicroVMExecutor(MicroVMConfig{
		Backend:      "firecracker",
		SnapshotPath: "/var/lib/evoreg/vm.snap",
		MemFilePath:  "/var/lib/evoreg/vm.mem",
		APIClient:    api,
		GuestRPC:     rpc,
	})
	art := sampleMicroVMArtifact(nil)
	in := map[string]any{"ticker": "NVDA"}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := exec.Execute(context.Background(), art, in)
		if !res.Success {
			b.Fatalf("unexpected failure: %+v", res)
		}
	}
}

func BenchmarkMicroVMWasmtimeDispatch(b *testing.B) {
	wasmBytes := []byte("\x00asm\x01\x00\x00\x00")
	runner := &fakeWasmRunner{
		resultJSON: []byte(`{"success":true,"output":{"ok":true}}`),
	}
	exec := NewMicroVMExecutor(MicroVMConfig{
		Backend: "wasmtime",
		Runner:  runner,
	})
	art := sampleMicroVMArtifact(nil)
	art.Payload.SourceCode = wasmBase64Prefix + base64.StdEncoding.EncodeToString(wasmBytes)
	in := map[string]any{"x": 1}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := exec.Execute(context.Background(), art, in)
		if !res.Success {
			b.Fatalf("unexpected failure: %+v", res)
		}
	}
}

func TestMicroVMRejectsFSAllowlistFailClosed(t *testing.T) {
	exec := NewMicroVMExecutor(MicroVMConfig{
		Backend: "wasmtime",
		Runner:  &fakeWasmRunner{},
	})
	art := sampleMicroVMArtifact(nil)
	art.SecurityManifest.FSAllowlist = []v1.FSAllowRule{
		{Alias: "desk", Path: t.TempDir(), Mode: "rw"},
	}
	res := exec.Execute(context.Background(), art, nil)
	if res.Success || res.ErrorType != "FSPolicyViolation" {
		t.Fatalf("expected Tier 2 microvm to reject fs_allowlist with FSPolicyViolation, got %+v", res)
	}
}
