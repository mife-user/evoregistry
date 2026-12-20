package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/ledger"
	"github.com/evoregistry/evoregistry/internal/model"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
	"github.com/evoregistry/evoregistry/internal/telemetry"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

type memPipeAddr string

func (a memPipeAddr) Network() string { return "pipe" }
func (a memPipeAddr) String() string  { return string(a) }

type memPipeListener struct {
	addr   memPipeAddr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newMemPipeServer(t *testing.T, handler http.Handler) (*http.Client, string, func()) {
	t.Helper()
	ln := &memPipeListener{
		addr:   memPipeAddr("127.0.0.1:18080"),
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
	srv := &http.Server{Handler: handler}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				cSide, sSide := net.Pipe()
				select {
				case ln.conns <- sSide:
					return cSide, nil
				case <-ln.closed:
					_ = cSide.Close()
					_ = sSide.Close()
					return nil, net.ErrClosed
				}
			},
		},
	}
	cleanup := func() {
		_ = ln.Close()
		_ = srv.Close()
		client.CloseIdleConnections()
		<-done
	}
	return client, "http://127.0.0.1:18080", cleanup
}

func (l *memPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *memPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *memPipeListener) Addr() net.Addr { return l.addr }

func setupTestMCPServer(t *testing.T) (*Server, *alias.Router, *store.MemoryWALStore, *events.MemoryBus) {
	t.Helper()
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(64)
	rt := alias.NewRouter(st, bus)
	srv := NewServer(st, rt, runtime.NewLocalRunner(), nil)
	srv.RegisterSubscriptions(bus)
	srv.SetHeartbeatInterval(50 * time.Millisecond)
	return srv, rt, st, bus
}

func readSSEUntil(t *testing.T, body io.Reader, match func(line string) bool, timeout time.Duration) string {
	t.Helper()
	ch := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(body)
		for scanner.Scan() {
			line := scanner.Text()
			if match(line) {
				ch <- line
				return
			}
		}
		if err := scanner.Err(); err != nil {
			errCh <- err
		} else {
			errCh <- io.EOF
		}
	}()
	select {
	case line := <-ch:
		return line
	case err := <-errCh:
		t.Fatalf("SSE stream ended before expected frame: %v", err)
		return ""
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for SSE frame after %s", timeout)
		return ""
	}
}

func TestStreamableHTTPSessionSSELifecycleAndNotifications(t *testing.T) {
	srv, rt, _, _ := setupTestMCPServer(t)
	defer srv.Close()

	mux := http.NewServeMux()
	mux.Handle("/mcp", srv)
	mux.HandleFunc("GET /mcp/sse", srv.ServeLegacySSE)
	client, baseURL, stopSrv := newMemPipeServer(t, mux)
	defer stopSrv()

	// 1. POST /mcp initialize 协商 2025-03-26 并下发 Mcp-Session-Id
	initReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`))
	initReq.Header.Set("Content-Type", "application/json")
	initResp, err := client.Do(initReq)
	if err != nil {
		t.Fatal(err)
	}
	initResp.Body.Close()
	sessID := initResp.Header.Get(mcpSessionHeader)
	if initResp.StatusCode != http.StatusOK || sessID == "" {
		t.Fatalf("expected 200 and Mcp-Session-Id, got status=%d sess=%q", initResp.StatusCode, sessID)
	}

	// 2. notifications/initialized（及任意无 id 通知）返回 202 Accepted
	notifReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	notifReq.Header.Set("Content-Type", "application/json")
	notifReq.Header.Set(mcpSessionHeader, sessID)
	notifResp, err := client.Do(notifReq)
	if err != nil {
		t.Fatal(err)
	}
	notifResp.Body.Close()
	if notifResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for notification, got %d", notifResp.StatusCode)
	}

	// 3. GET /mcp 建立 SSE 长连接（校验心跳与路由变更主动推送）
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()
	getReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/mcp", nil)
	getReq.Header.Set("Accept", "text/event-stream")
	getReq.Header.Set(mcpSessionHeader, sessID)
	sseResp, err := client.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected SSE 200 text/event-stream, got %d %s", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}

	// 校验初始连接注释与心跳注释
	_ = readSSEUntil(t, sseResp.Body, func(line string) bool {
		return line == ": connected"
	}, 2*time.Second)
	_ = readSSEUntil(t, sseResp.Body, func(line string) bool {
		return line == ": ping"
	}, 2*time.Second)

	// 触发 BindDirect / StartCandidateRollout / PromoteCandidate / InstantRollback 并验证通知推送
	if _, err := rt.BindDirect("tool:sse_demo@stable", "tool:sse_demo", "sha256:v1", v1.SideEffectReadOnly); err != nil {
		t.Fatal(err)
	}
	lineBind := readSSEUntil(t, sseResp.Body, func(line string) bool {
		return strings.HasPrefix(line, "data: ") && strings.Contains(line, "notifications/tools/list_changed")
	}, 2*time.Second)
	if !strings.Contains(lineBind, `"jsonrpc":"2.0"`) {
		t.Fatalf("unexpected notification payload: %s", lineBind)
	}

	if _, err := rt.StartCandidateRollout(context.Background(), "tool:sse_demo@stable", "sha256:v2", true, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.PromoteCandidate(context.Background(), "tool:sse_demo@stable"); err != nil {
		t.Fatal(err)
	}
	_ = readSSEUntil(t, sseResp.Body, func(line string) bool {
		return strings.HasPrefix(line, "data: ") && strings.Contains(line, "notifications/tools/list_changed")
	}, 2*time.Second)

	if _, err := rt.InstantRollback(context.Background(), "tool:sse_demo@stable", "test rollback"); err != nil {
		t.Fatal(err)
	}
	_ = readSSEUntil(t, sseResp.Body, func(line string) bool {
		return strings.HasPrefix(line, "data: ") && strings.Contains(line, "notifications/tools/list_changed")
	}, 2*time.Second)

	// 4. DELETE /mcp 销毁会话并立即关闭 SSE 流，后续使用该 sessionID 必须返回 404
	delReq, _ := http.NewRequest(http.MethodDelete, baseURL+"/mcp", nil)
	delReq.Header.Set(mcpSessionHeader, sessID)
	delResp, err := client.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 No Content on DELETE /mcp, got %d", delResp.StatusCode)
	}

	// 验证 SSE 流在 DELETE 后立即 EOF
	eofCh := make(chan error, 1)
	go func() {
		_, rErr := io.Copy(io.Discard, sseResp.Body)
		eofCh <- rErr
	}()
	select {
	case <-eofCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected GET /mcp SSE stream to close promptly after DELETE /mcp")
	}

	afterDelReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	afterDelReq.Header.Set("Content-Type", "application/json")
	afterDelReq.Header.Set(mcpSessionHeader, sessID)
	afterDelResp, err := client.Do(afterDelReq)
	if err != nil {
		t.Fatal(err)
	}
	afterDelResp.Body.Close()
	if afterDelResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE session, got %d", afterDelResp.StatusCode)
	}
}

func TestLegacySSEContentNegotiationAndErrorCodes(t *testing.T) {
	srv, rt, _, _ := setupTestMCPServer(t)
	defer srv.Close()

	mux := http.NewServeMux()
	mux.Handle("/mcp", srv)
	mux.HandleFunc("GET /mcp/sse", srv.ServeLegacySSE)
	client, baseURL, stopSrv := newMemPipeServer(t, mux)
	defer stopSrv()

	// 1. 传统 GET /mcp/sse 首帧返回 endpoint
	legacyResp, err := client.Get(baseURL + "/mcp/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer legacyResp.Body.Close()
	if legacyResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /mcp/sse, got %d", legacyResp.StatusCode)
	}
	epLine := readSSEUntil(t, legacyResp.Body, func(line string) bool {
		return strings.HasPrefix(line, "data: /mcp?sessionId=")
	}, 2*time.Second)
	endpointPath := strings.TrimPrefix(epLine, "data: ")

	// POST /mcp?sessionId=... 返回 202 Accepted，并通过 SSE 通道投递响应
	postResp, err := client.Post(baseURL+endpointPath, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":77,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted on legacy POST, got %d", postResp.StatusCode)
	}
	rpcLine := readSSEUntil(t, legacyResp.Body, func(line string) bool {
		return strings.HasPrefix(line, "data: ") && strings.Contains(line, `"id":77`)
	}, 2*time.Second)
	if !strings.Contains(rpcLine, `"result":{}`) {
		t.Fatalf("unexpected legacy SSE RPC response: %s", rpcLine)
	}

	// 路由变更同样推送至 legacy SSE
	if _, err := rt.BindDirect("tool:legacy@stable", "tool:legacy", "sha256:v1", v1.SideEffectReadOnly); err != nil {
		t.Fatal(err)
	}
	_ = readSSEUntil(t, legacyResp.Body, func(line string) bool {
		return strings.HasPrefix(line, "data: ") && strings.Contains(line, "notifications/tools/list_changed")
	}, 2*time.Second)

	// 2. 内容协商：仅 Accept: text/event-stream 时 POST /mcp 直接以 SSE 帧响应
	ssePostReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"ping"}`))
	ssePostReq.Header.Set("Content-Type", "application/json")
	ssePostReq.Header.Set("Accept", "text/event-stream")
	ssePostResp, err := client.Do(ssePostReq)
	if err != nil {
		t.Fatal(err)
	}
	rawSSEPost, _ := io.ReadAll(ssePostResp.Body)
	ssePostResp.Body.Close()
	if !strings.Contains(ssePostResp.Header.Get("Content-Type"), "text/event-stream") || !strings.Contains(string(rawSSEPost), `"id":9`) {
		t.Fatalf("expected SSE frame on Accept: text/event-stream, ct=%q body=%s", ssePostResp.Header.Get("Content-Type"), rawSSEPost)
	}

	// 3. 错误码与安全边界：406 (;q=0) / 405 / 400 / 404 / 403 Origin / 415 Content-Type / 跨模式会话隔离
	badAcceptReq, _ := http.NewRequest(http.MethodGet, baseURL+"/mcp", nil)
	badAcceptReq.Header.Set("Accept", "text/event-stream;q=0, application/json")
	badAcceptResp, _ := client.Do(badAcceptReq)
	badAcceptResp.Body.Close()
	if badAcceptResp.StatusCode != http.StatusNotAcceptable {
		t.Fatalf("expected 406 on GET /mcp with text/event-stream;q=0, got %d", badAcceptResp.StatusCode)
	}

	badOriginReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	badOriginReq.Header.Set("Content-Type", "application/json")
	badOriginReq.Header.Set("Origin", "https://evil.attacker.example")
	badOriginResp, _ := client.Do(badOriginReq)
	badOriginResp.Body.Close()
	if badOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on untrusted Origin, got %d", badOriginResp.StatusCode)
	}

	badCTReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	badCTReq.Header.Set("Content-Type", "text/plain")
	badCTResp, _ := client.Do(badCTReq)
	badCTResp.Body.Close()
	if badCTResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on text/plain Content-Type, got %d", badCTResp.StatusCode)
	}

	trailReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}{"smuggled":1}`))
	trailReq.Header.Set("Content-Type", "application/json")
	trailResp, _ := client.Do(trailReq)
	trailResp.Body.Close()
	if trailResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON payload, got %d", trailResp.StatusCode)
	}

	// 跨传输模式会话隔离：legacy sessionId 不能被 DELETE /mcp 当作 Streamable 会话销毁
	legacySessID := strings.TrimPrefix(endpointPath, "/mcp?sessionId=")
	crossDelReq, _ := http.NewRequest(http.MethodDelete, baseURL+"/mcp", nil)
	crossDelReq.Header.Set(mcpSessionHeader, legacySessID)
	crossDelResp, _ := client.Do(crossDelReq)
	crossDelResp.Body.Close()
	if crossDelResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 deleting legacy session via Streamable DELETE, got %d", crossDelResp.StatusCode)
	}

	putReq, _ := http.NewRequest(http.MethodPut, baseURL+"/mcp", nil)
	putResp, _ := client.Do(putReq)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PUT /mcp, got %d", putResp.StatusCode)
	}

	delNoHdrReq, _ := http.NewRequest(http.MethodDelete, baseURL+"/mcp", nil)
	delNoHdrResp, _ := client.Do(delNoHdrReq)
	delNoHdrResp.Body.Close()
	if delNoHdrResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on DELETE /mcp without Mcp-Session-Id, got %d", delNoHdrResp.StatusCode)
	}

	del404Req, _ := http.NewRequest(http.MethodDelete, baseURL+"/mcp", nil)
	del404Req.Header.Set(mcpSessionHeader, "mcp-unknown")
	del404Resp, _ := client.Do(del404Req)
	del404Resp.Body.Close()
	if del404Resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on DELETE unknown session, got %d", del404Resp.StatusCode)
	}

	get404Req, _ := http.NewRequest(http.MethodGet, baseURL+"/mcp", nil)
	get404Req.Header.Set("Accept", "text/event-stream")
	get404Req.Header.Set(mcpSessionHeader, "mcp-unknown")
	get404Resp, _ := client.Do(get404Req)
	get404Resp.Body.Close()
	if get404Resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on GET /mcp with unknown session, got %d", get404Resp.StatusCode)
	}
}

func TestServeStdioConcurrentNotificationsAndBackpressure(t *testing.T) {
	srv, rt, _, _ := setupTestMCPServer(t)

	// 1. 慢客户端背压测试：注册一个永不消费的订阅者，连续发送 > subscriberChannelDepth 通知不得阻塞路由晋升
	slowSess, err := srv.createSession(false)
	if err != nil {
		t.Fatal(err)
	}
	slowSub, err := srv.addSubscriber(slowSess.id, false)
	if err != nil {
		t.Fatal(err)
	}
	doneCh := make(chan struct{})
	go func() {
		for i := 0; i < subscriberChannelDepth*2; i++ {
			srv.NotifyToolsListChanged(context.Background())
		}
		close(doneCh)
	}()
	select {
	case <-doneCh:
	case <-time.After(time.Second):
		t.Fatal("NotifyToolsListChanged blocked on slow subscriber")
	}
	srv.removeSubscriber(slowSub.id)

	// 2. ServeStdio 并发写入与 notifications/tools/list_changed 推送（-race 校验）
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdioWG sync.WaitGroup
	stdioWG.Add(1)
	go func() {
		defer stdioWG.Done()
		_ = srv.ServeStdio(ctx, inR, outW)
		_ = outW.Close()
	}()

	var lines []string
	var linesMu sync.Mutex
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			linesMu.Lock()
			lines = append(lines, sc.Text())
			linesMu.Unlock()
		}
	}()

	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n")
	// 并发触发多次 BindDirect 推送通知
	for i := 0; i < 3; i++ {
		if _, err := rt.BindDirect("tool:stdio_a@stable", "tool:stdio_a", "sha256:v1", v1.SideEffectReadOnly); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")

	deadline := time.Now().Add(2 * time.Second)
	foundInit, foundList, foundNotif := false, false, false
	for time.Now().Before(deadline) {
		linesMu.Lock()
		for _, l := range lines {
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) == nil {
				if m["method"] == "notifications/tools/list_changed" {
					foundNotif = true
				}
				if id, ok := m["id"].(float64); ok && id == 1 {
					foundInit = true
				}
				if id, ok := m["id"].(float64); ok && id == 2 {
					foundList = true
				}
			}
		}
		linesMu.Unlock()
		if foundInit && foundList && foundNotif {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = inW.Close()
	stdioWG.Wait()
	<-readDone
	_ = srv.Close()

	if !foundInit || !foundList || !foundNotif {
		t.Fatalf("expected stdio init=%v list=%v notif=%v, lines=%v", foundInit, foundList, foundNotif, lines)
	}

	// 验证 Close() 后资源释放与 shadow mirror 无竞态
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(RPCNotification{JSONRPC: "2.0", Method: "notifications/tools/list_changed"})
}

type nonFlusherWriter struct {
	hdr  http.Header
	code int
	buf  bytes.Buffer
}

func (w *nonFlusherWriter) Header() http.Header         { return w.hdr }
func (w *nonFlusherWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *nonFlusherWriter) WriteHeader(code int)        { w.code = code }

func TestMCPShadowMirrorCloseRaceQuarantineListAndBackpressure(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(64)
	rt := alias.NewRouter(st, bus)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	bExec := &barrierExecutor{
		inner:      runtime.NewLocalRunner(),
		targetHash: "sha256:v2-mirror",
		entered:    entered,
		release:    release,
	}
	srv := NewServer(st, rt, bExec, nil)
	srv.RegisterSubscriptions(bus)

	// 注册只读主版与候选版并启用 shadow_mirror
	v1Art := v1.ToolArtifact{
		ContentHash:     "sha256:v1-mirror",
		Name:            "tool:mirror_test",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	v2Art := v1Art
	v2Art.ContentHash = "sha256:v2-mirror"
	_ = st.PutArtifact(store.ArtifactRecord{Artifact: v1Art, State: model.ArtifactActive}, nil)
	_ = st.PutArtifact(store.ArtifactRecord{Artifact: v2Art, State: model.ArtifactActive}, nil)
	_, _ = rt.BindDirect("tool:mirror_test@stable", v1Art.Name, v1Art.ContentHash, v1.SideEffectReadOnly)
	_, _ = rt.StartCandidateRollout(context.Background(), "tool:mirror_test@stable", v2Art.ContentHash, true, 100)

	// 注册一个已熔断工具，验证 tools/list 自动过滤 quarantined_open
	_, _ = rt.BindDirect("tool:dead_tool@stable", "tool:dead_tool", "sha256:dead", v1.SideEffectReadOnly)
	_, _ = rt.InstantRollback(context.Background(), "tool:dead_tool@stable", "dead")

	listResp := srv.HandleRequest(context.Background(), RPCRequest{JSONRPC: "2.0", ID: 1, Method: "tools/list"})
	rawList, _ := json.Marshal(listResp.Result)
	if strings.Contains(string(rawList), "tool:dead_tool@stable") || !strings.Contains(string(rawList), "tool:mirror_test@stable") {
		t.Fatalf("expected quarantined_open filtered from tools/list, got %s", rawList)
	}

	// 验证 legacy SSE 通道满时返回 503 而非静默丢弃 RPC 响应
	legSess, err := srv.createSession(true)
	if err != nil {
		t.Fatal(err)
	}
	legSub, err := srv.addSubscriber(legSess.id, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < subscriberChannelDepth; i++ {
		legSub.ch <- sseFrame{id: uint64(i + 1), event: "message", payload: "fill"}
	}
	rec503 := httptest.NewRecorder()
	req503 := httptest.NewRequest(http.MethodPost, "/mcp?sessionId="+legSess.id, strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"ping"}`))
	req503.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(rec503, req503)
	if rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when legacy SSE queue full, got %d", rec503.Code)
	}
	srv.removeSubscriber(legSub.id)
	srv.deleteSessionForMode(legSess.id, true)

	// 无 http.Flusher 返回 500
	nf := &nonFlusherWriter{hdr: make(http.Header)}
	reqNF := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	reqNF.Header.Set("Accept", "text/event-stream")
	srv.ServeHTTP(nf, reqNF)
	if nf.code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when ResponseWriter lacks Flusher, got %d", nf.code)
	}

	// 并发 shadow_mirror tools/call 与 Server.Close() 必须无 WaitGroup 竞态/panic（精确同步到镜像协程在途状态）
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			params, _ := json.Marshal(map[string]any{"name": "tool:mirror_test@stable", "arguments": map[string]any{"ticker": "NVDA"}})
			_ = srv.HandleRequest(context.Background(), RPCRequest{JSONRPC: "2.0", ID: 9, Method: "tools/call", Params: params})
		}()
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("timed out waiting for shadow_mirror goroutine barrier")
	}
	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		_ = srv.Close()
	}()
	close(release)
	<-closeDone
	wg.Wait()

	// Close 后新请求必须返回 503
	recClosed := httptest.NewRecorder()
	reqClosed := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqClosed.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(recClosed, reqClosed)
	if recClosed.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after Server.Close(), got %d", recClosed.Code)
	}
}

type barrierExecutor struct {
	inner      runtime.ToolExecutor
	targetHash string
	entered    chan struct{}
	release    chan struct{}
}

func (b *barrierExecutor) Execute(ctx context.Context, artifact v1.ToolArtifact, input map[string]any) runtime.ExecutionResult {
	if artifact.ContentHash == b.targetHash {
		select {
		case b.entered <- struct{}{}:
		default:
		}
		if b.release != nil {
			select {
			case <-b.release:
			case <-ctx.Done():
			}
		}
	}
	return b.inner.Execute(ctx, artifact, input)
}

type countingExecutor struct {
	calls int
}

func (e *countingExecutor) Execute(_ context.Context, _ v1.ToolArtifact, _ map[string]any) runtime.ExecutionResult {
	e.calls++
	return runtime.ExecutionResult{Success: true, Output: map[string]any{"ok": true}, DurationMS: 1}
}

func TestMCPToolCallInputSchemaEnforcementNoTelemetryPollution(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(32)
	led := ledger.NewService(st, bus)
	rt := alias.NewRouter(st, bus)
	tel := telemetry.NewCollector(telemetry.DefaultConfig(), st, led, rt, bus)
	exec := &countingExecutor{}
	srv := NewServer(st, rt, exec, tel)
	defer srv.Close()

	art := v1.ToolArtifact{
		ContentHash:     "sha256:mcp-schema-v1",
		Name:            "tool:strict_mcp",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Contract: v1.ContractSpec{
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"ticker", "year"},
				"properties": map[string]any{
					"ticker": map[string]any{"type": "string", "pattern": `^[A-Z]{2,5}$`},
					"year":   map[string]any{"type": "integer", "minimum": 2020},
				},
				"additionalProperties": false,
			},
		},
		Payload: v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	if err := st.PutArtifact(store.ArtifactRecord{Artifact: art, State: model.ArtifactActive}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.BindDirect("tool:strict_mcp@stable", art.Name, art.ContentHash, art.SideEffectLevel); err != nil {
		t.Fatal(err)
	}

	// 非法入参应触发 JSON-RPC -32602 Invalid params，不执行工具且不产生任何遥测失败/熔断记录
	badParams, _ := json.Marshal(map[string]any{
		"name":      "tool:strict_mcp@stable",
		"arguments": map[string]any{"ticker": "bad!", "year": 2010},
	})
	badResp := srv.HandleRequest(context.Background(), RPCRequest{JSONRPC: "2.0", ID: 101, Method: "tools/call", Params: badParams})
	if badResp.Error == nil || badResp.Error.Code != -32602 {
		t.Fatalf("expected JSON-RPC -32602 on invalid arguments, got resp=%+v", badResp)
	}
	if exec.calls != 0 {
		t.Fatalf("expected executor not invoked on schema violation, calls=%d", exec.calls)
	}
	if snaps := st.ListSnapshots(); len(snaps) != 0 {
		t.Fatalf("expected zero forensic snapshots/telemetry pollution on -32602, got %+v", snaps)
	}

	// 合法入参正常执行（注意 JSON 数字反序列化为 float64(2025) 须通过 integer 校验）
	goodParams, _ := json.Marshal(map[string]any{
		"name":      "tool:strict_mcp@stable",
		"arguments": map[string]any{"ticker": "NVDA", "year": 2025},
	})
	goodResp := srv.HandleRequest(context.Background(), RPCRequest{JSONRPC: "2.0", ID: 102, Method: "tools/call", Params: goodParams})
	if goodResp.Error != nil || exec.calls != 1 {
		t.Fatalf("expected valid call to succeed once, err=%+v calls=%d", goodResp.Error, exec.calls)
	}

	// 存储层存在损坏 InputSchema 时，tools/call 必须返回 -32603 Internal error 而非 -32602
	corruptArt := v1.ToolArtifact{
		ContentHash:     "sha256:corrupt-schema",
		Name:            "tool:corrupt_schema",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Contract:        v1.ContractSpec{InputSchema: map[string]any{"type": "bogus"}},
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	_ = st.PutArtifact(store.ArtifactRecord{Artifact: corruptArt, State: model.ArtifactActive}, nil)
	_, _ = rt.BindDirect("tool:corrupt_schema@stable", corruptArt.Name, corruptArt.ContentHash, corruptArt.SideEffectLevel)
	corruptParams, _ := json.Marshal(map[string]any{"name": "tool:corrupt_schema@stable", "arguments": map[string]any{}})
	corruptResp := srv.HandleRequest(context.Background(), RPCRequest{JSONRPC: "2.0", ID: 103, Method: "tools/call", Params: corruptParams})
	if corruptResp.Error == nil || corruptResp.Error.Code != -32603 {
		t.Fatalf("expected JSON-RPC -32603 on stored corrupt schema, got %+v", corruptResp)
	}
}

func TestH303MCPSessionCapLRUEvictionAndStreamCleanup(t *testing.T) {
	srv, _, _, _ := setupTestMCPServer(t)
	defer srv.Close()
	srv.SetMaxSessions(3)

	s1, err := srv.createSession(false)
	if err != nil {
		t.Fatal(err)
	}
	if len(s1.id) != len("mcp-")+32 {
		t.Fatalf("expected 128-bit session id (32 hex chars), got %q", s1.id)
	}
	sub1, err := srv.addSubscriber(s1.id, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(sub1.id) != len("sse-")+32 {
		t.Fatalf("expected 128-bit stream id (32 hex chars), got %q", sub1.id)
	}

	// s2 较旧，s3 较新；触摸 s1 使其比 s2 更新，插入 s4 时必须淘汰 s2 而非 s1
	s2, err := srv.createSession(false)
	if err != nil {
		t.Fatal(err)
	}
	sub2, err := srv.addSubscriber(s2.id, false)
	if err != nil {
		t.Fatal(err)
	}
	s3, err := srv.createSession(false)
	if err != nil {
		t.Fatal(err)
	}

	srv.mu.Lock()
	srv.sessions[s1.id].lastSeen = time.Now().UTC().Add(-2 * time.Minute)
	srv.sessions[s2.id].lastSeen = time.Now().UTC().Add(-5 * time.Minute)
	srv.sessions[s3.id].lastSeen = time.Now().UTC().Add(-1 * time.Minute)
	srv.mu.Unlock()

	if _, ok := srv.getSessionForMode(s1.id, false); !ok {
		t.Fatal("expected s1 to exist")
	}

	s4, err := srv.createSession(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.getSessionForMode(s2.id, false); ok {
		t.Fatalf("expected LRU session s2 (%s) to be evicted", s2.id)
	}
	select {
	case <-sub2.done:
	case <-time.After(time.Second):
		t.Fatal("expected evicted session s2 SSE stream to be closed")
	}
	if _, ok := srv.getSessionForMode(s1.id, false); !ok {
		t.Fatal("expected recently touched s1 to survive LRU eviction")
	}
	if _, ok := srv.getSessionForMode(s4.id, false); !ok {
		t.Fatal("expected newly created s4 to exist")
	}

	// 过期非 legacy 会话必须优先于未过期的旧会话被淘汰
	srv.mu.Lock()
	srv.sessions[s3.id].lastSeen = time.Now().UTC().Add(-(defaultSessionTTL + time.Minute))
	srv.mu.Unlock()
	if _, err := srv.createSession(false); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.getSessionForMode(s3.id, false); ok {
		t.Fatal("expected expired session s3 to be swept before LRU eviction")
	}
	select {
	case <-sub1.done:
		t.Fatal("expected surviving s1 stream to stay open")
	default:
	}

	// 全为 legacy 会话时，超上限仍须淘汰最老 legacy 会话
	srv.SetMaxSessions(2)
	leg1, err := srv.createSession(true)
	if err != nil {
		t.Fatal(err)
	}
	legSub1, err := srv.addSubscriber(leg1.id, true)
	if err != nil {
		t.Fatal(err)
	}
	leg2, err := srv.createSession(true)
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.sessions[leg1.id].lastSeen = time.Now().UTC().Add(-10 * time.Minute)
	srv.sessions[leg2.id].lastSeen = time.Now().UTC().Add(-1 * time.Minute)
	srv.mu.Unlock()
	if _, err := srv.createSession(true); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.getSessionForMode(leg1.id, true); ok {
		t.Fatal("expected oldest legacy session leg1 to be evicted at capacity")
	}
	select {
	case <-legSub1.done:
	case <-time.After(time.Second):
		t.Fatal("expected evicted legacy session stream to close")
	}
}

func TestH303MCPValidateOriginStrictAntiDNSRebinding(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		host   string
		isTLS  bool
		want   bool
	}{
		{"empty origin allowed for CLI", "", "127.0.0.1:8080", false, true},
		{"exact loopback match", "http://127.0.0.1:18080", "127.0.0.1:18080", false, true},
		{"exact domain default https port", "https://mcp.example.com", "mcp.example.com", true, true},
		{"exact domain explicit default https port", "https://mcp.example.com:443", "mcp.example.com", true, true},
		{"exact domain explicit default http port", "http://mcp.example.com:80", "mcp.example.com", false, true},
		{"exact ipv6 match", "https://[::1]:8443", "[::1]:8443", true, true},
		{"case and trailing dot normalized", "HTTPS://MCP.EXAMPLE.COM.", "mcp.example.com:443", true, true},
		{"reject localhost vs 127.0.0.1", "http://localhost:18080", "127.0.0.1:18080", false, false},
		{"reject loopback cross-port", "http://127.0.0.1:9999", "127.0.0.1:18080", false, false},
		{"reject loopback origin to prod host", "http://127.0.0.1:18080", "prod.internal:8080", false, false},
		{"reject DNS rebinding evil host", "https://evil.attacker.example", "mcp.example.com", true, false},
		{"reject http origin on TLS server", "http://mcp.example.com:443", "mcp.example.com:443", true, false},
		{"reject origin null", "null", "127.0.0.1:18080", false, false},
		{"reject origin with userinfo", "http://user:pass@127.0.0.1:18080", "127.0.0.1:18080", false, false},
		{"reject origin with path", "http://127.0.0.1:18080/api", "127.0.0.1:18080", false, false},
		{"reject origin with query", "http://127.0.0.1:18080?x=1", "127.0.0.1:18080", false, false},
		{"reject origin with fragment", "http://127.0.0.1:18080#top", "127.0.0.1:18080", false, false},
		{"reject origin with trailing colon", "http://127.0.0.1:", "127.0.0.1:80", false, false},
		{"reject empty request Host", "http://127.0.0.1:18080", "", false, false},
		{"reject malformed request Host port", "http://127.0.0.1:18080", "127.0.0.1:99999", false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.isTLS {
				req.TLS = &tls.ConnectionState{}
			}
			if got := validateMCPOrigin(req); got != tc.want {
				t.Fatalf("validateMCPOrigin(origin=%q, host=%q, tls=%v) = %v, want %v", tc.origin, tc.host, tc.isTLS, got, tc.want)
			}
		})
	}
}

type mirrorTestExecutor struct {
	mu           sync.Mutex
	mirrorGate   chan struct{}
	mirrorArgs   []map[string]any
	mirrorCalled chan struct{}
}

func (e *mirrorTestExecutor) Execute(ctx context.Context, art v1.ToolArtifact, input map[string]any) runtime.ExecutionResult {
	if art.ContentHash == "sha256:v1-primary" {
		// 故意原地篡改入参 map 与嵌套 slice/map，验证镜像收到的是深拷贝副本且无竞态
		if input != nil {
			input["mutated"] = true
			if nested, ok := input["nested"].(map[string]any); ok {
				nested["flag"] = "corrupted"
			}
			if items, ok := input["items"].([]any); ok && len(items) > 0 {
				items[0] = "corrupted"
			}
		}
		return runtime.ExecutionResult{Success: true, Output: map[string]any{"primary": true}, DurationMS: 1}
	}
	e.mu.Lock()
	e.mirrorArgs = append(e.mirrorArgs, input)
	e.mu.Unlock()
	if e.mirrorCalled != nil {
		select {
		case e.mirrorCalled <- struct{}{}:
		default:
		}
	}
	if e.mirrorGate != nil {
		select {
		case <-e.mirrorGate:
		case <-ctx.Done():
			return runtime.ExecutionResult{Success: false, ErrorType: "canceled"}
		}
	}
	return runtime.ExecutionResult{Success: true, Output: map[string]any{"mirror": true}, DurationMS: 1}
}

func TestH303MCPShadowMirrorNonBlockingSemAndArgsDeepCopy(t *testing.T) {
	st, err := store.NewMemoryWALStore("")
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemoryBus(32)
	rt := alias.NewRouter(st, bus)
	exec := &mirrorTestExecutor{
		mirrorGate:   make(chan struct{}),
		mirrorCalled: make(chan struct{}, 64),
	}
	srv := NewServer(st, rt, exec, nil)

	v1Art := v1.ToolArtifact{
		ContentHash:     "sha256:v1-primary",
		Name:            "tool:mirror_guard",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	v2Art := v1Art
	v2Art.ContentHash = "sha256:v2-shadow"
	_ = st.PutArtifact(store.ArtifactRecord{Artifact: v1Art, State: model.ArtifactActive}, nil)
	_ = st.PutArtifact(store.ArtifactRecord{Artifact: v2Art, State: model.ArtifactActive}, nil)
	_, _ = rt.BindDirect("tool:mirror_guard@stable", v1Art.Name, v1Art.ContentHash, v1.SideEffectReadOnly)
	_, _ = rt.StartCandidateRollout(context.Background(), "tool:mirror_guard@stable", v2Art.ContentHash, true, 100)

	totalCalls := maxShadowMirrorConcurrency + 10
	for i := 0; i < totalCalls; i++ {
		params, _ := json.Marshal(map[string]any{
			"name": "tool:mirror_guard@stable",
			"arguments": map[string]any{
				"idx":    i,
				"nested": map[string]any{"flag": "clean"},
				"items":  []any{"clean", fmt.Sprintf("item-%d", i)},
			},
		})
		resp := srv.HandleRequest(context.Background(), RPCRequest{JSONRPC: "2.0", ID: i + 1, Method: "tools/call", Params: params})
		if resp.Error != nil {
			t.Fatalf("call %d failed: %+v", i, resp.Error)
		}
	}

	// 必须立即非阻塞丢弃超出 maxShadowMirrorConcurrency 的镜像请求
	if dropped := srv.DroppedMirrorCount(); dropped != 10 {
		t.Fatalf("expected exactly 10 dropped shadow mirrors, got %d", dropped)
	}
	close(exec.mirrorGate)
	_ = srv.Close()

	exec.mu.Lock()
	defer exec.mu.Unlock()
	if len(exec.mirrorArgs) != maxShadowMirrorConcurrency {
		t.Fatalf("expected %d mirror executions, got %d", maxShadowMirrorConcurrency, len(exec.mirrorArgs))
	}
	for i, ma := range exec.mirrorArgs {
		if _, polluted := ma["mutated"]; polluted {
			t.Fatalf("mirror %d args polluted by primary executor mutation: %+v", i, ma)
		}
		nested, _ := ma["nested"].(map[string]any)
		if nested["flag"] != "clean" {
			t.Fatalf("mirror %d nested map polluted: %+v", i, ma)
		}
		items, _ := ma["items"].([]any)
		if len(items) == 0 || items[0] != "clean" {
			t.Fatalf("mirror %d slice polluted: %+v", i, ma)
		}
	}
}

func TestH303ReviewFixesOriginAllowlistLegacyAtomicityAndCloneGuards(t *testing.T) {
	// 1. DNS Rebinding 防护：配置 AllowedHosts 后同时校验 Host 与 Origin（含无 Origin 头请求）
	srv, rt, st, _ := setupTestMCPServer(t)
	defer srv.Close()
	srv.SetAllowedHosts([]string{"127.0.0.1", "localhost", "[::1]"})

	rebindReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	rebindReq.Host = "evil.attacker.example:8080"
	rebindReq.Header.Set("Origin", "http://evil.attacker.example:8080")
	rebindReq.Header.Set("Content-Type", "application/json")
	recRebind := httptest.NewRecorder()
	srv.ServeHTTP(recRebind, rebindReq)
	if recRebind.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on DNS rebinding Origin==Host outside allowlist, got %d", recRebind.Code)
	}

	noOriginRebindReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	noOriginRebindReq.Host = "evil.attacker.example:8080"
	noOriginRebindReq.Header.Set("Content-Type", "application/json")
	recNoOriginRebind := httptest.NewRecorder()
	srv.ServeHTTP(recNoOriginRebind, noOriginRebindReq)
	if recNoOriginRebind.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on Host outside allowlist even without Origin, got %d", recNoOriginRebind.Code)
	}

	// 多 Origin 头与纯空白 Origin 必须拒绝
	multiOriginReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	multiOriginReq.Host = "127.0.0.1:8080"
	multiOriginReq.Header.Add("Origin", "http://127.0.0.1:8080")
	multiOriginReq.Header.Add("Origin", "https://evil.example")
	if srv.validateMCPOrigin(multiOriginReq) {
		t.Fatal("expected multiple Origin headers to be rejected")
	}
	blankOriginReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	blankOriginReq.Host = "127.0.0.1:8080"
	blankOriginReq.Header.Set("Origin", "   ")
	if srv.validateMCPOrigin(blankOriginReq) {
		t.Fatal("expected whitespace-only Origin header to be rejected")
	}

	// IPv6 规范化等价与前导零端口/裸 IPv6/双尾点拒绝
	v6Req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	v6Req.Host = "[::1]:8443"
	v6Req.Header.Set("Origin", "https://[0:0:0:0:0:0:0:1]:8443")
	if !srv.validateMCPOrigin(v6Req) {
		t.Fatal("expected canonicalized IPv6 Origin to match [::1]:8443")
	}
	bareV6Req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	bareV6Req.Host = "::1"
	bareV6Req.Header.Set("Origin", "http://[::1]")
	if srv.validateMCPOrigin(bareV6Req) {
		t.Fatal("expected bare unbracketed IPv6 Host to be rejected")
	}
	leadingZeroPortReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	leadingZeroPortReq.Host = "127.0.0.1:8080"
	leadingZeroPortReq.Header.Set("Origin", "http://127.0.0.1:08080")
	if srv.validateMCPOrigin(leadingZeroPortReq) {
		t.Fatal("expected leading-zero port to be rejected")
	}

	// RequireHTTPS（TLS 终止反代后）阻断 http:// 降级
	srv.SetRequireHTTPS(true)
	downgradeReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	downgradeReq.Host = "127.0.0.1"
	downgradeReq.Header.Set("Origin", "http://127.0.0.1")
	if srv.validateMCPOrigin(downgradeReq) {
		t.Fatal("expected http:// Origin to be rejected when RequireHTTPS is true")
	}
	srv.SetRequireHTTPS(false)

	// 2. cloneMCPMap 拒绝循环 map 与超深 (>64) 嵌套，shadow_mirror 跳过且计入 DroppedMirrorCount
	cyclicArgs := map[string]any{}
	cyclicArgs["self"] = cyclicArgs
	if _, err := cloneMCPMap(cyclicArgs); err == nil {
		t.Fatal("expected cloneMCPMap to reject cyclic map")
	}
	deepArgs := map[string]any{"leaf": "ok"}
	for i := 0; i < 80; i++ {
		deepArgs = map[string]any{"nest": deepArgs}
	}
	if _, err := cloneMCPMap(deepArgs); err == nil {
		t.Fatal("expected cloneMCPMap to reject nesting depth > 64")
	}
	v1Art := v1.ToolArtifact{
		ContentHash:     "sha256:v1-deep-mirror",
		Name:            "tool:deep_mirror",
		ActorRole:       v1.ActorHuman,
		SideEffectLevel: v1.SideEffectReadOnly,
		Payload:         v1.ToolPayload{Entrypoint: "main:execute", SourceCode: "def execute(p): return {}"},
	}
	v2Art := v1Art
	v2Art.ContentHash = "sha256:v2-deep-mirror"
	_ = st.PutArtifact(store.ArtifactRecord{Artifact: v1Art, State: model.ArtifactActive}, nil)
	_ = st.PutArtifact(store.ArtifactRecord{Artifact: v2Art, State: model.ArtifactActive}, nil)
	_, _ = rt.BindDirect("tool:deep_mirror@stable", v1Art.Name, v1Art.ContentHash, v1.SideEffectReadOnly)
	_, _ = rt.StartCandidateRollout(context.Background(), "tool:deep_mirror@stable", v2Art.ContentHash, true, 100)
	beforeDrop := srv.DroppedMirrorCount()
	if _, _, err := srv.callTool(context.Background(), "tool:deep_mirror@stable", deepArgs); err != nil {
		t.Fatalf("expected primary callTool to succeed while dropping uncloneable mirror: %v", err)
	}
	if srv.DroppedMirrorCount() != beforeDrop+1 {
		t.Fatalf("expected DroppedMirrorCount to increment on deep args mirror drop")
	}

	// 3. createLegacySessionAndSubscriber 在流满时不得淘汰既有会话，且 addSubscriber 拒绝不存在的会话
	srv2, _, _, _ := setupTestMCPServer(t)
	defer srv2.Close()
	if _, err := srv2.addSubscriber("mcp-nonexistent", false); err == nil {
		t.Fatal("expected addSubscriber to reject nonexistent sessionID")
	}
	srv2.SetMaxSessions(maxSSEStreams)
	var keepSess *mcpSession
	for i := 0; i < maxSSEStreams; i++ {
		ss, _, err := srv2.createLegacySessionAndSubscriber()
		if err != nil {
			t.Fatalf("legacy session %d failed: %v", i, err)
		}
		if i == 0 {
			keepSess = ss
		}
	}
	if _, _, err := srv2.createLegacySessionAndSubscriber(); err == nil {
		t.Fatal("expected createLegacySessionAndSubscriber to fail when streams full")
	}
	if _, ok := srv2.getSessionForMode(keepSess.id, true); !ok {
		t.Fatal("expected existing legacy session to NOT be evicted when stream limit is full")
	}
}

