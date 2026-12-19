package events

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

type pipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(addrStr string) *pipeListener {
	tcpAddr, _ := net.ResolveTCPAddr("tcp", addrStr)
	if tcpAddr == nil {
		tcpAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4222}
	}
	return &pipeListener{
		addr:   tcpAddr,
		conns:  make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case l.conns <- c2:
		return c1, nil
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.conns:
		return c, nil
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

type mockNATSClient struct {
	nc   net.Conn
	bw   *bufio.Writer
	subs map[string]string // sid -> subject
}

type mockNATSServer struct {
	ln           *pipeListener
	requireToken string
	jetStream    bool
	failPubAck   atomic.Bool
	mu           sync.Mutex
	clients      []*mockNATSClient
	streams      []string
	wg           sync.WaitGroup
}

func startMockNATSServer(t *testing.T, token string, jetStream bool) *mockNATSServer {
	t.Helper()
	ln := newPipeListener("127.0.0.1:4222")
	s := &mockNATSServer{
		ln:           ln,
		requireToken: token,
		jetStream:    jetStream,
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				s.serveClient(c)
			}(nc)
		}
	}()
	return s
}

func (s *mockNATSServer) close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for _, c := range s.clients {
		_ = c.nc.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *mockNATSServer) dropAllClients() {
	s.mu.Lock()
	for _, c := range s.clients {
		_ = c.nc.Close()
	}
	s.clients = nil
	s.mu.Unlock()
}

func (s *mockNATSServer) serveClient(nc net.Conn) {
	defer nc.Close()
	br := bufio.NewReader(nc)
	bw := bufio.NewWriter(nc)

	_, _ = bw.WriteString(`INFO {"server_id":"mock-nats","version":"2.10.0","headers":true,"max_payload":8388608}` + "\r\n")
	_ = bw.Flush()

	mc := &mockNATSClient{nc: nc, bw: bw, subs: make(map[string]string)}
	s.mu.Lock()
	s.clients = append(s.clients, mc)
	s.mu.Unlock()

	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(trimmed, "CONNECT "):
			var opts map[string]any
			_ = json.Unmarshal([]byte(strings.TrimPrefix(trimmed, "CONNECT ")), &opts)
			if s.requireToken != "" {
				tok, _ := opts["auth_token"].(string)
				if tok != s.requireToken {
					_, _ = bw.WriteString("-ERR 'Authorization Violation'\r\n")
					_ = bw.Flush()
					return
				}
			}
		case trimmed == "PING":
			_, _ = bw.WriteString("PONG\r\n")
			_ = bw.Flush()
		case strings.HasPrefix(trimmed, "SUB "):
			fields := strings.Fields(trimmed)
			if len(fields) >= 3 {
				subj := fields[1]
				sid := fields[len(fields)-1]
				s.mu.Lock()
				mc.subs[sid] = subj
				s.mu.Unlock()
			}
		case strings.HasPrefix(trimmed, "UNSUB "):
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				s.mu.Lock()
				delete(mc.subs, fields[1])
				s.mu.Unlock()
			}
		case strings.HasPrefix(trimmed, "PUB "), strings.HasPrefix(trimmed, "HPUB "):
			isHPUB := strings.HasPrefix(trimmed, "HPUB ")
			fields := strings.Fields(trimmed)
			subj := fields[1]
			var replyTo string
			var hdrLen, totalLen int
			if isHPUB {
				if len(fields) == 5 {
					replyTo = fields[2]
					hdrLen, _ = strconv.Atoi(fields[3])
					totalLen, _ = strconv.Atoi(fields[4])
				} else {
					hdrLen, _ = strconv.Atoi(fields[2])
					totalLen, _ = strconv.Atoi(fields[3])
				}
			} else {
				if len(fields) == 4 {
					replyTo = fields[2]
					totalLen, _ = strconv.Atoi(fields[3])
				} else {
					totalLen, _ = strconv.Atoi(fields[2])
				}
			}
			buf := make([]byte, totalLen+2)
			if _, err := io.ReadFull(br, buf); err != nil {
				return
			}
			raw := buf[:totalLen]
			payload := raw[hdrLen:]

			if strings.HasPrefix(subj, "$JS.API.STREAM.CREATE.") && replyTo != "" {
				streamName := strings.TrimPrefix(subj, "$JS.API.STREAM.CREATE.")
				s.mu.Lock()
				s.streams = append(s.streams, streamName)
				s.mu.Unlock()
				ack := `{"config":{"name":"` + streamName + `"}}`
				s.deliver(replyTo, []byte(ack))
				continue
			}

			if s.jetStream && replyTo != "" {
				if s.failPubAck.Load() {
					s.deliver(replyTo, []byte(`{"error":{"code":500,"description":"stream storage full"}}`))
					continue
				}
				s.deliver(replyTo, []byte(`{"stream":"EVOREGISTRY_EVENTS","seq":1}`))
			}
			s.deliver(subj, payload)
		}
	}
}

func (s *mockNATSServer) deliver(subj string, payload []byte) {
	s.mu.Lock()
	clients := append([]*mockNATSClient(nil), s.clients...)
	s.mu.Unlock()

	for _, c := range clients {
		s.mu.Lock()
		var matchedSIDs []string
		for sid, pattern := range c.subs {
			if natsSubjectMatch(pattern, subj) {
				matchedSIDs = append(matchedSIDs, sid)
			}
		}
		s.mu.Unlock()
		for _, sid := range matchedSIDs {
			_, _ = fmt.Fprintf(c.bw, "MSG %s %s %d\r\n", subj, sid, len(payload))
			_, _ = c.bw.Write(payload)
			_, _ = c.bw.WriteString("\r\n")
			_ = c.bw.Flush()
		}
	}
}

func natsSubjectMatch(pattern, subj string) bool {
	if pattern == subj {
		return true
	}
	if strings.HasSuffix(pattern, ".>") {
		prefix := strings.TrimSuffix(pattern, ">")
		return strings.HasPrefix(subj, prefix)
	}
	return false
}

func TestNATSBusCoreJetStreamAndReconnect(t *testing.T) {
	srv := startMockNATSServer(t, "secret-tok", true)
	defer srv.close()

	bus, err := NewNATSBus(NATSConfig{
		URL:            "nats://secret-tok@127.0.0.1:4222",
		Stream:         "EVOREGISTRY_EVENTS",
		UseJetStream:   true,
		EnsureStream:   true,
		ReconnectWait:  30 * time.Millisecond,
		PublishTimeout: 2 * time.Second,
		DialContext:    srv.ln.DialContext,
	})
	if err != nil {
		t.Fatalf("NewNATSBus: %v", err)
	}
	defer bus.Close()

	srv.mu.Lock()
	hasStream := len(srv.streams) == 1 && srv.streams[0] == "EVOREGISTRY_EVENTS"
	srv.mu.Unlock()
	if !hasStream {
		t.Fatal("expected EnsureStream to create EVOREGISTRY_EVENTS")
	}

	gotCh := make(chan cloudevents.Event, 4)
	bus.Subscribe(cloudevents.EventRoutePromoted, func(_ context.Context, evt cloudevents.Event) error {
		gotCh <- evt
		return nil
	})

	evt1 := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "core", "tool:a@stable", map[string]any{"ok": true})
	if err := bus.Publish(context.Background(), evt1); err != nil {
		t.Fatalf("Publish evt1: %v", err)
	}

	select {
	case got := <-gotCh:
		if got.ID != evt1.ID {
			t.Fatalf("expected event id %s, got %s", evt1.ID, got.ID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for NATS event")
	}

	// JetStream PubAck 拒绝应返回错误以便 Outbox 重试
	srv.failPubAck.Store(true)
	if err := bus.Publish(context.Background(), cloudevents.NewEvent(cloudevents.EventRoutePromoted, "core", "s", nil)); err == nil || !strings.Contains(err.Error(), "stream storage full") {
		t.Fatalf("expected JetStream PubAck error, got %v", err)
	}
	srv.failPubAck.Store(false)

	// 注入检查：非法 event type 或 queue_group 不允许换行符/空格
	if err := bus.Publish(context.Background(), cloudevents.Event{ID: "x", Type: "bad\r\nsub"}); err == nil {
		t.Fatal("expected error for CRLF in event type")
	}
	if _, err := NewNATSBus(NATSConfig{
		URL:         "nats://secret-tok@127.0.0.1:4222",
		QueueGroup:  "bad group\r\n",
		DialContext: srv.ln.DialContext,
	}); err == nil {
		t.Fatal("expected error for whitespace in queue_group")
	}

	// 模拟连接断开并重连自动恢复 SUB 订阅
	srv.dropAllClients()
	deadline := time.Now().Add(2 * time.Second)
	var pubErr error
	for time.Now().Before(deadline) {
		evt2 := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "core", "tool:b@stable", nil)
		pubErr = bus.Publish(context.Background(), evt2)
		if pubErr == nil {
			select {
			case got := <-gotCh:
				if got.ID == evt2.ID {
					return
				}
			case <-time.After(500 * time.Millisecond):
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("expected NATS reconnect and resubscribe to succeed, last err=%v", pubErr)
}

func TestWebhookBusBroadcastHMACDedupAndRetry(t *testing.T) {
	// 使用内存 http.RoundTripper 绑定 Handler，在零真实 socket 连接的沙盒环境测试完整 HTTP Webhook 协议栈
	routes := make(map[string]http.Handler)
	var mu sync.RWMutex
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			mu.RLock()
			h := routes[req.URL.Host]
			mu.RUnlock()
			if h == nil {
				return nil, fmt.Errorf("unknown host %s", req.URL.Host)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}

	busA, err := NewWebhookBus(WebhookConfig{
		NodeID:        "replica-a",
		SigningSecret: "cluster-hmac-secret",
		HTTPClient:    client,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer busA.Close()

	busB, err := NewWebhookBus(WebhookConfig{
		NodeID:        "replica-b",
		SigningSecret: "cluster-hmac-secret",
		HTTPClient:    client,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer busB.Close()

	mu.Lock()
	routes["replica-a.local"] = busA
	routes["replica-b.local"] = busB
	mu.Unlock()

	if err := busA.AddEndpoint(WebhookEndpoint{URL: "http://replica-b.local/v1/events/ingest", MaxRetries: 2}); err != nil {
		t.Fatal(err)
	}

	var failFirst atomic.Bool
	failFirst.Store(true)
	var receivedCount atomic.Int32
	busB.Subscribe(cloudevents.EventRoutePromoted, func(_ context.Context, evt cloudevents.Event) error {
		if failFirst.Swap(false) {
			return errors.New("transient handler failure")
		}
		receivedCount.Add(1)
		return nil
	})

	evt := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "replica-a", "tool:fin@stable", map[string]any{"v": 2})
	if err := busA.Publish(context.Background(), evt); err != nil {
		t.Fatalf("WebhookBus Publish with retry failed: %v", err)
	}
	if receivedCount.Load() != 1 {
		t.Fatalf("expected busB to receive event once after retry, got %d", receivedCount.Load())
	}

	// 验证未签名 / 伪造签名请求被拒绝
	badReq := httptest.NewRequest(http.MethodPost, "http://replica-b.local/v1/events/ingest", strings.NewReader(`{"id":"x","type":"t"}`))
	rec := httptest.NewRecorder()
	busB.ServeHTTP(rec, badReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing signature, got %d", rec.Code)
	}

	// 验证重复事件幂等去重
	body, _ := json.Marshal(evt)
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	sig := "sha256=" + computeTimestampedHMACSHA256Hex("cluster-hmac-secret", ts, body)
	dupReq := httptest.NewRequest(http.MethodPost, "http://replica-b.local/v1/events/ingest", strings.NewReader(string(body)))
	dupReq.Header.Set("X-EvoRegistry-Origin", "replica-a")
	dupReq.Header.Set(HeaderWebhookTimestamp, ts)
	dupReq.Header.Set("X-EvoRegistry-Signature-256", sig)
	dupRec := httptest.NewRecorder()
	busB.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusOK || !strings.Contains(dupRec.Body.String(), "duplicate") {
		t.Fatalf("expected duplicate ack, got %d %s", dupRec.Code, dupRec.Body.String())
	}
	if receivedCount.Load() != 1 {
		t.Fatalf("duplicate event must not re-invoke handler, count=%d", receivedCount.Load())
	}

	// 验证同源 Origin 防回环
	selfReq := httptest.NewRequest(http.MethodPost, "http://replica-a.local/v1/events/ingest", strings.NewReader(string(body)))
	selfReq.Header.Set("X-EvoRegistry-Origin", "replica-a")
	selfReq.Header.Set(HeaderWebhookTimestamp, ts)
	selfReq.Header.Set("X-EvoRegistry-Signature-256", sig)
	selfRec := httptest.NewRecorder()
	busA.ServeHTTP(selfRec, selfReq)
	if selfRec.Code != http.StatusOK || !strings.Contains(selfRec.Body.String(), "ignored_self_origin") {
		t.Fatalf("expected ignored_self_origin, got %d %s", selfRec.Code, selfRec.Body.String())
	}
}

func TestWebhookBusIgnoresEnvProxyAndBlocksSSRF(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")

	// 1. 初始化阶段即拦截云元数据 IP 字面量（Fail-Closed）
	if _, err := NewWebhookBus(WebhookConfig{
		NodeID:          "ssrf-init-check",
		SigningSecret:   "secret",
		BlockPrivateIPs: true,
		BlockLinkLocal:  true,
		Endpoints: []WebhookEndpoint{
			{URL: "http://169.254.169.254/latest/meta-data/", MaxRetries: 3, Timeout: 500 * time.Millisecond},
		},
	}); err == nil || !strings.Contains(err.Error(), "ssrf guard") {
		t.Fatalf("expected NewWebhookBus to reject metadata IP literal, got %v", err)
	}

	// 2. 拨号层即使设置了 HTTP_PROXY/HTTPS_PROXY 也必须直连守卫并立即短路不重试
	bus, err := NewWebhookBus(WebhookConfig{
		NodeID:          "ssrf-check",
		SigningSecret:   "secret",
		BlockPrivateIPs: true,
		BlockLinkLocal:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	bus.mu.Lock()
	bus.endpoints = append(bus.endpoints, WebhookEndpoint{
		URL:        "http://169.254.169.254/latest/meta-data/",
		MaxRetries: 3,
		Timeout:    500 * time.Millisecond,
	})
	bus.mu.Unlock()

	start := time.Now()
	err = bus.Publish(context.Background(), cloudevents.NewEvent(cloudevents.EventRoutePromoted, "core", "tool:a@stable", nil))
	if err == nil || !strings.Contains(err.Error(), "ssrf guard") {
		t.Fatalf("expected ssrf guard block even with HTTP_PROXY set, got %v", err)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("expected deterministic SSRF error not to retry/backoff, took %s", time.Since(start))
	}
	if _, err := validateWebhookEndpointURL("http://user:pass@example.com/hook", false, false); err == nil {
		t.Fatal("expected webhook URL with embedded credentials rejected")
	}
}

func TestWebhookBusHardeningH108(t *testing.T) {
	// 1. RequireSecret 空密钥 Fail-Closed
	if _, err := NewWebhookBus(WebhookConfig{NodeID: "n1", RequireSecret: true}); err == nil {
		t.Fatal("expected NewWebhookBus to fail-closed when RequireSecret=true and secret is empty")
	}

	// 2. MaxEndpoints 上限 + ExpiresAt 过期清理 + SSRF 拦截
	bus, err := NewWebhookBus(WebhookConfig{
		NodeID:          "hardened",
		SigningSecret:   "wh-secret",
		RequireSecret:   true,
		MaxEndpoints:    2,
		BlockPrivateIPs: true,
		BlockLinkLocal:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()

	if err := bus.AddEndpoint(WebhookEndpoint{URL: "http://169.254.169.254/hook"}); err == nil {
		t.Fatal("expected metadata SSRF endpoint rejected")
	}
	if err := bus.AddEndpoint(WebhookEndpoint{URL: "https://expired.example/hook", ExpiresAt: time.Now().UTC().Add(-time.Second)}); err == nil {
		t.Fatal("expected already-expired endpoint rejected")
	}
	if err := bus.AddEndpoint(WebhookEndpoint{URL: "  https://b.example/hook  ", Secret: "ep-secret", ExpiresAt: time.Now().UTC().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := bus.AddEndpoint(WebhookEndpoint{URL: "https://c.example/hook", ExpiresAt: time.Now().UTC().Add(time.Minute)}); err != nil {
		t.Fatalf("expected second endpoint accepted, got %v", err)
	}
	if eps := bus.ListEndpoints(); len(eps) != 2 || eps[0].URL != "https://b.example/hook" || eps[0].Secret != "" {
		t.Fatalf("expected trimmed URL and scrubbed Secret in ListEndpoints, got %+v", eps)
	}
	if err := bus.AddEndpoint(WebhookEndpoint{URL: "https://d.example/hook", ExpiresAt: time.Now().UTC().Add(time.Minute)}); err == nil {
		t.Fatal("expected endpoint limit error when MaxEndpoints=2 reached")
	}

	// 3. 入站缺少时间戳或时间戳超限/溢出被拒绝
	evt := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "src", "tool:a", nil)
	body, _ := json.Marshal(evt)
	noTS := httptest.NewRequest(http.MethodPost, "/v1/events/ingest", strings.NewReader(string(body)))
	noTS.Header.Set("X-EvoRegistry-Signature-256", "sha256="+computeHMACSHA256Hex("wh-secret", body))
	noTSRec := httptest.NewRecorder()
	bus.ServeHTTP(noTSRec, noTS)
	if noTSRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing timestamp, got %d", noTSRec.Code)
	}

	for _, badTS := range []string{"9223372036854775807", "-9223372036854775808", strconv.FormatInt(time.Now().UTC().Add(-15*time.Minute).Unix(), 10)} {
		req := httptest.NewRequest(http.MethodPost, "/v1/events/ingest", strings.NewReader(string(body)))
		req.Header.Set(HeaderWebhookTimestamp, badTS)
		req.Header.Set("X-EvoRegistry-Signature-256", "sha256="+computeTimestampedHMACSHA256Hex("wh-secret", badTS, body))
		rec := httptest.NewRecorder()
		bus.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for bad/skewed timestamp %s, got %d", badTS, rec.Code)
		}
	}

	// 4. 去重表有序淘汰：最早过期的键必须被优先驱逐，最新写入的键必须保留
	now := time.Now().UTC()
	bus.mu.Lock()
	bus.seen = make(map[string]time.Time, maxSeenDedupEntries)
	for i := 0; i < maxSeenDedupEntries; i++ {
		bus.seen[fmt.Sprintf("ev-%d", i)] = now.Add(time.Duration(i+1) * time.Second)
	}
	bus.markSeenLocked("ev-newest", now)
	_, oldestKept := bus.seen["ev-0"]
	_, newestKept := bus.seen["ev-newest"]
	_, latestOldKept := bus.seen[fmt.Sprintf("ev-%d", maxSeenDedupEntries-1)]
	bus.mu.Unlock()
	if oldestKept || !newestKept || !latestOldKept {
		t.Fatalf("expected earliest-expiry eviction: oldestKept=%v newestKept=%v latestOldKept=%v", oldestKept, newestKept, latestOldKept)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestNATSBusHardeningH302(t *testing.T) {
	// 1. readNATSLineBounded 超限拒绝
	if _, err := readNATSLineBounded(bufio.NewReader(strings.NewReader(strings.Repeat("A", 128)+"\n")), 64); err == nil {
		t.Fatal("expected oversized NATS protocol line rejected")
	}

	// 2. publishSubjectForEvent 拦截通配符与空段；subscribeSubjectForEvent 允许 "*"
	bus := &NATSBus{
		cfg:           NATSConfig{PublishTimeout: 50 * time.Millisecond},
		subjectPrefix: "evo.events",
		inboxes:       make(map[string]inboxEntry),
		closeCtx:      context.Background(),
		dispatchCh:    make(chan natsIncoming, 1),
	}
	for _, bad := range []string{"", "*", "a.*.b", "a.>", "a..b", ".a", "a.", "a b", "a\vb", "a\fb", "a\u00a0b", "a\x00b"} {
		if _, err := bus.publishSubjectForEvent(bad); err == nil {
			t.Fatalf("expected publishSubjectForEvent(%q) rejected", bad)
		}
	}
	if got, err := bus.subscribeSubjectForEvent("*"); err != nil || got != "evo.events.>" {
		t.Fatalf("expected subscribe wildcard accepted, got %q err=%v", got, err)
	}

	// 3. handleMSG 拒绝缺失 \r\n 尾分隔符的帧
	badFrame := "evo.events.test 1 4\r\nabcdXX"
	br := bufio.NewReader(strings.NewReader(badFrame))
	line, err := readNATSLineBounded(br, maxNATSLineBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := bus.handleMSG(br, strings.TrimSpace(line), false); err == nil {
		t.Fatal("expected handleMSG to reject frame without trailing CRLF")
	}

	// 4. 慢消费者丢消息计数
	evtJSON, _ := json.Marshal(cloudevents.NewEvent("io.evoregistry.test", "src", "s1", nil))
	msgBody := string(evtJSON) + "\r\n"
	argsLine := fmt.Sprintf("evo.events.io.evoregistry.test 1 %d", len(evtJSON))
	if err := bus.handleMSG(bufio.NewReader(strings.NewReader(msgBody)), argsLine, false); err != nil {
		t.Fatalf("first handleMSG failed: %v", err)
	}
	if err := bus.handleMSG(bufio.NewReader(strings.NewReader(msgBody)), argsLine, false); err != nil {
		t.Fatalf("second handleMSG failed: %v", err)
	}
	if bus.DroppedCount() != 1 {
		t.Fatalf("expected DroppedCount=1 when dispatchCh cap=1 overflows, got %d", bus.DroppedCount())
	}

	// 5. invokeHandlerSafe 捕获 panic
	bus.invokeHandlerSafe(func(_ context.Context, _ cloudevents.Event) error {
		panic("boom handler")
	}, cloudevents.Event{ID: "p1", Type: "t"})

	// 6. writeWithTimeoutLocked 写超时立即关断连接避免 connMu 死锁
	c1, c2 := net.Pipe()
	defer c2.Close()
	bus.nc = c1
	bus.bw = bufio.NewWriter(c1)
	bus.connMu.Lock()
	wErr := bus.writeWithTimeoutLocked(func(bw *bufio.Writer) error {
		_, err := bw.WriteString("PING\r\n")
		return err
	})
	ncAfter := bus.nc
	bus.connMu.Unlock()
	if wErr == nil || ncAfter != nil {
		t.Fatalf("expected write timeout to error and clear conn, err=%v nc=%v", wErr, ncAfter)
	}
}
