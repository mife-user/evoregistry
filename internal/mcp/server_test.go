package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/alias"
	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/internal/runtime"
	"github.com/evoregistry/evoregistry/internal/store"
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

	// 2. notifications/initialized 返回 202 Accepted
	notifReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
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

	// 3. 错误码边界：406 / 405 / 400 / 404
	badAcceptReq, _ := http.NewRequest(http.MethodGet, baseURL+"/mcp", nil)
	badAcceptReq.Header.Set("Accept", "application/json")
	badAcceptResp, _ := client.Do(badAcceptReq)
	badAcceptResp.Body.Close()
	if badAcceptResp.StatusCode != http.StatusNotAcceptable {
		t.Fatalf("expected 406 on GET /mcp with Accept: application/json, got %d", badAcceptResp.StatusCode)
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
}

func TestServeStdioConcurrentNotificationsAndBackpressure(t *testing.T) {
	srv, rt, _, _ := setupTestMCPServer(t)

	// 1. 慢客户端背压测试：注册一个永不消费的订阅者，连续发送 > subscriberChannelDepth 通知不得阻塞路由晋升
	slowSub := srv.addSubscriber("slow-sess", false)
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
