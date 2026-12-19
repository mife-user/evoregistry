package egress

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

// pipeListener 基于内存 net.Pipe 实现 net.Listener，可在禁止 loopback connect 的沙盒环境完整测试代理协议栈。
type pipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(addrStr string) *pipeListener {
	tcpAddr, err := net.ResolveTCPAddr("tcp", addrStr)
	if err != nil {
		tcpAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18081}
	}
	return &pipeListener{
		addr:   tcpAddr,
		conns:  make(chan net.Conn, 32),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Dial() (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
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
	l.once.Do(func() {
		close(l.closed)
	})
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return l.addr
}

func startMemoryUpstreamHTTP(t *testing.T, handler http.Handler) (*pipeListener, func()) {
	t.Helper()
	ln := newPipeListener("127.0.0.1:19001")
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(ln)
	}()
	return ln, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = ln.Close()
	}
}

func newProxiedHTTPClient(proxyLn *pipeListener, proxyURLStr string) (*http.Client, error) {
	parsed, err := url.Parse(proxyURLStr)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(parsed),
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return proxyLn.Dial()
			},
			DisableKeepAlives: true,
		},
	}, nil
}

func TestTransparentProxyAuthAndHTTPAllowlistAnd4xxCapture(t *testing.T) {
	var upstreamHits atomic.Int32
	var seenProxyAuthHeader atomic.Value
	upstreamLn, stopUpstream := startMemoryUpstreamHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		seenProxyAuthHeader.Store(r.Header.Get("Proxy-Authorization"))
		if strings.Contains(r.URL.Path, "/fail") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"deprecated field annual_revenue"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"ok","data":{"total_revenue_usd":120500000000}}`)
	}))
	defer stopUpstream()

	proxyLn := newPipeListener("127.0.0.1:18081")
	vcr := NewVCRStore()
	proxy := NewTransparentProxy(vcr, WithDialContext(func(_ context.Context, _, _ string) (net.Conn, error) {
		return upstreamLn.Dial()
	}))
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatalf("proxy serve failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	}()

	// 1. 无鉴权/错误凭证必须返回 407
	unauthClient, err := newProxiedHTTPClient(proxyLn, "http://evoreg:wrongtoken@"+proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}
	resp407, err := unauthClient.Get("http://api.sec.gov/v1/company/NVDA")
	if err != nil {
		t.Fatalf("unauth request error: %v", err)
	}
	_ = resp407.Body.Close()
	if resp407.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 for invalid proxy token, got %d", resp407.StatusCode)
	}

	art := v1.ToolArtifact{
		Name:            "tool:sec_fetch",
		SideEffectLevel: v1.SideEffectReadOnly,
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: []string{`^http://api\.sec\.gov/v1/.*`},
		},
	}

	// 2. 合法会话：放行白名单、剥离 Proxy-Authorization、优先捕获 4xx 异常样本
	sessID, proxyURL, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newProxiedHTTPClient(proxyLn, proxyURL)
	if err != nil {
		t.Fatal(err)
	}

	reqOK, _ := http.NewRequest(http.MethodGet, "http://api.sec.gov/v1/company/NVDA", nil)
	reqOK.Header.Set("Authorization", "Bearer sk-secret-1234")
	respOK, err := client.Do(reqOK)
	if err != nil {
		t.Fatalf("allowed request failed: %v", err)
	}
	bodyOK, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || !strings.Contains(string(bodyOK), "total_revenue_usd") {
		t.Fatalf("unexpected ok response: status=%d body=%s", respOK.StatusCode, bodyOK)
	}
	if leaked, _ := seenProxyAuthHeader.Load().(string); leaked != "" {
		t.Fatalf("Proxy-Authorization leaked to upstream: %q", leaked)
	}

	// 再发一次 400 错误，EndSession.LastExchange 应捕获该异常响应
	respFail, err := client.Get("http://api.sec.gov/v1/company/fail")
	if err != nil {
		t.Fatalf("4xx request error: %v", err)
	}
	_ = respFail.Body.Close()
	if respFail.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 from upstream, got %d", respFail.StatusCode)
	}

	sum := proxy.EndSession(sessID)
	if sum.BlockedError != "" {
		t.Fatalf("expected no block error, got %q", sum.BlockedError)
	}
	if sum.LastExchange == nil || sum.LastExchange.ResponseStatus != 400 || !strings.Contains(sum.LastExchange.ResponseBodySample, "deprecated field") {
		t.Fatalf("expected 4xx exchange captured as LastExchange, got %+v", sum.LastExchange)
	}

	// 3. 越权域名必须返回 403 且完全不触达上游
	hitsBefore := upstreamHits.Load()
	sessID2, proxyURL2, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}
	client2, _ := newProxiedHTTPClient(proxyLn, proxyURL2)
	respBlocked, err := client2.Get("http://evil.attacker.local/steal")
	if err != nil {
		t.Fatalf("blocked request transport error: %v", err)
	}
	_ = respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed URL, got %d", respBlocked.StatusCode)
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatalf("disallowed request touched upstream! before=%d after=%d", hitsBefore, upstreamHits.Load())
	}
	sum2 := proxy.EndSession(sessID2)
	if !strings.Contains(sum2.BlockedError, "evil.attacker.local") {
		t.Fatalf("expected BlockedError mentioning evil.attacker.local, got %q", sum2.BlockedError)
	}
}

func TestTransparentProxyVCRRecordAndReplayForWriteTools(t *testing.T) {
	var upstreamWrites atomic.Int32
	upstreamLn, stopUpstream := startMemoryUpstreamHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := upstreamWrites.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"tx_id":"tx-%d"}`, n)
	}))
	defer stopUpstream()

	proxyLn := newPipeListener("127.0.0.1:18082")
	vcr := NewVCRStore()
	proxy := NewTransparentProxy(vcr, WithDialContext(func(_ context.Context, _, _ string) (net.Conn, error) {
		return upstreamLn.Dial()
	}))
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	}()

	writeArt := v1.ToolArtifact{
		Name:            "tool:ledger_post",
		SideEffectLevel: v1.SideEffectIdempotentWrite,
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: []string{`^http://ledger\.internal/v1/.*`},
		},
	}

	// 1. 生产录制阶段（replayVCR=false）：放行一次写请求并自动录制到 VCRStore
	sessRec, urlRec, err := proxy.StartSession(writeArt, false)
	if err != nil {
		t.Fatal(err)
	}
	cRec, _ := newProxiedHTTPClient(proxyLn, urlRec)
	r1, err := cRec.Post("http://ledger.internal/v1/transfer", "application/json", strings.NewReader(`{"amt":10}`))
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusCreated || !strings.Contains(string(b1), "tx-1") {
		t.Fatalf("expected recorded write 201 tx-1, got %d %s", r1.StatusCode, b1)
	}
	_ = proxy.EndSession(sessRec)
	if upstreamWrites.Load() != 1 {
		t.Fatalf("expected 1 upstream write during record, got %d", upstreamWrites.Load())
	}

	// 2. 沙盒回放阶段（replayVCR=true）：命中 VCR 桩，零外部请求！
	sessRep, urlRep, err := proxy.StartSession(writeArt, true)
	if err != nil {
		t.Fatal(err)
	}
	cRep, _ := newProxiedHTTPClient(proxyLn, urlRep)
	r2, err := cRep.Post("http://ledger.internal/v1/transfer", "application/json", strings.NewReader(`{"amt":10}`))
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusCreated || !strings.Contains(string(b2), "tx-1") || r2.Header.Get("X-EvoRegistry-VCR") != "replayed" {
		t.Fatalf("expected VCR replay response, got status=%d header=%q body=%s", r2.StatusCode, r2.Header.Get("X-EvoRegistry-VCR"), b2)
	}
	if upstreamWrites.Load() != 1 {
		t.Fatalf("expected 0 extra upstream writes during VCR replay, got %d", upstreamWrites.Load())
	}
	_ = proxy.EndSession(sessRep)

	// 3. non_idempotent 工具无桩回放必须返回 403
	nonIdemArt := writeArt
	nonIdemArt.SideEffectLevel = v1.SideEffectNonIdempotent
	sessNI, urlNI, err := proxy.StartSession(nonIdemArt, true)
	if err != nil {
		t.Fatal(err)
	}
	cNI, _ := newProxiedHTTPClient(proxyLn, urlNI)
	r3, err := cNI.Post("http://ledger.internal/v1/unstubbed", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unstubbed non_idempotent replay, got %d", r3.StatusCode)
	}
	sumNI := proxy.EndSession(sessNI)
	if !strings.Contains(sumNI.BlockedError, "vcr stub required") {
		t.Fatalf("expected vcr stub required BlockedError, got %q", sumNI.BlockedError)
	}
}

func TestTransparentProxyConnectAuthorityAndTunneling(t *testing.T) {
	proxyLn := newPipeListener("127.0.0.1:18083")
	var dialCount atomic.Int32
	proxy := NewTransparentProxy(NewVCRStore(), WithDialContext(func(_ context.Context, _, addr string) (net.Conn, error) {
		dialCount.Add(1)
		if addr != "api.sec.gov:443" {
			return nil, errors.New("unexpected dial target: " + addr)
		}
		clientSide, serverSide := net.Pipe()
		go func() {
			defer serverSide.Close()
			buf := make([]byte, 64)
			n, err := serverSide.Read(buf)
			if err != nil {
				return
			}
			_, _ = serverSide.Write([]byte("ECHO:" + string(buf[:n])))
		}()
		return clientSide, nil
	}))
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	}()

	sendConnect := func(token, hostPort string) (int, net.Conn, *bufio.Reader) {
		conn, err := proxyLn.Dial()
		if err != nil {
			t.Fatal(err)
		}
		auth := base64.StdEncoding.EncodeToString([]byte("evoreg:" + token))
		rawReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", hostPort, hostPort, auth)
		if _, err := io.WriteString(conn, rawReq); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, conn, br
	}

	readOnlyArt := v1.ToolArtifact{
		Name:            "tool:https_tool",
		SideEffectLevel: v1.SideEffectReadOnly,
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: []string{`^https://api\.sec\.gov/v1/.*`},
		},
	}

	// 1. 合法 CONNECT api.sec.gov:443 -> 200 Connection Established 且双向透传成功
	sessID, _, err := proxy.StartSession(readOnlyArt, false)
	if err != nil {
		t.Fatal(err)
	}
	status, conn, br := sendConnect(sessID, "api.sec.gov:443")
	if status != http.StatusOK {
		_ = conn.Close()
		t.Fatalf("expected 200 for allowed CONNECT, got %d", status)
	}
	_, _ = io.WriteString(conn, "HELLO_TUNNEL")
	echoBuf := make([]byte, len("ECHO:HELLO_TUNNEL"))
	if _, err := io.ReadFull(br, echoBuf); err != nil {
		_ = conn.Close()
		t.Fatalf("tunnel read failed: %v", err)
	}
	_ = conn.Close()
	if string(echoBuf) != "ECHO:HELLO_TUNNEL" {
		t.Fatalf("unexpected tunnel echo: %q", echoBuf)
	}

	// 2. 越权域名 evil.com:443 -> 403
	statusEvil, cEvil, _ := sendConnect(sessID, "evil.com:443")
	_ = cEvil.Close()
	if statusEvil != http.StatusForbidden {
		t.Fatalf("expected 403 for evil.com:443, got %d", statusEvil)
	}

	// 3. 越权端口 api.sec.gov:22 -> 403 (防止 SSH 端口穿透)
	statusPort22, c22, _ := sendConnect(sessID, "api.sec.gov:22")
	_ = c22.Close()
	if statusPort22 != http.StatusForbidden {
		t.Fatalf("expected 403 for non-443 port api.sec.gov:22, got %d", statusPort22)
	}
	_ = proxy.EndSession(sessID)

	// 4. 纯 http:// 规则严禁放行 CONNECT -> 403
	httpOnlyArt := readOnlyArt
	httpOnlyArt.SecurityManifest.EgressAllowlist = []string{`^http://api\.sec\.gov/v1/.*`}
	sessHTTP, _, _ := proxy.StartSession(httpOnlyArt, false)
	statusHTTPOnly, cHTTPOnly, _ := sendConnect(sessHTTP, "api.sec.gov:443")
	_ = cHTTPOnly.Close()
	if statusHTTPOnly != http.StatusForbidden {
		t.Fatalf("expected 403 for http-only allowlist on CONNECT, got %d", statusHTTPOnly)
	}
	_ = proxy.EndSession(sessHTTP)

	// 5. 非只读工具在 replayVCR=true 时禁止建立不透明 CONNECT 隧道 -> 403
	writeArt := readOnlyArt
	writeArt.SideEffectLevel = v1.SideEffectIdempotentWrite
	sessWriteVCR, _, _ := proxy.StartSession(writeArt, true)
	statusWriteVCR, cWV, _ := sendConnect(sessWriteVCR, "api.sec.gov:443")
	_ = cWV.Close()
	if statusWriteVCR != http.StatusForbidden {
		t.Fatalf("expected 403 for non-readonly CONNECT under VCR replay, got %d", statusWriteVCR)
	}
	_ = proxy.EndSession(sessWriteVCR)

	if dialCount.Load() != 1 {
		t.Fatalf("expected only 1 successful upstream dial, got %d", dialCount.Load())
	}
}

func TestValidateConnectAuthorityAndEgressURLSecurity(t *testing.T) {
	cases := []struct {
		name      string
		hostPort  string
		allowlist []string
		wantAllow bool
	}{
		{"group alternation port 443", "api.sec.gov:443", []string{`^https://(?:api|data)\.sec\.gov.*`}, true},
		{"group alternation blocks ssh port 22", "api.sec.gov:22", []string{`^https://(?:api|data)\.sec\.gov.*`}, false},
		{"char class negated slash allowed 443", "sub.sec.gov:443", []string{`^https://[^/]+\.sec\.gov/.*`}, true},
		{"char class negated slash blocks port 22", "sub.sec.gov:22", []string{`^https://[^/]+\.sec\.gov/.*`}, false},
		{"optional path group allowed 443", "api.sec.gov:443", []string{`^https://api\.sec\.gov(?:/v1/.*)?$`}, true},
		{"explicit custom port 8443 allowed", "api.sec.gov:8443", []string{`^https://api\.sec\.gov:8443/.*`}, true},
		{"explicit custom port 8443 blocks 22", "api.sec.gov:22", []string{`^https://api\.sec\.gov:8443/.*`}, false},
		{"wildcard port bypass blocked", "api.sec.gov:22", []string{`^https://api\.sec\.gov(?::\d+)?/.*`}, false},
		{"ipv6 bracketed allowed 443", "[::1]:443", []string{`^https://\[::1\]/v1/.*`}, true},
		{"top level alternation rejected", "a.com:443", []string{`^https://a\.com|http://evil\.com/.*`}, false},
	}
	for _, tc := range cases {
		err := ValidateConnectAuthority(tc.hostPort, tc.allowlist)
		if tc.wantAllow && err != nil {
			t.Errorf("%s: expected allow, got %v", tc.name, err)
		}
		if !tc.wantAllow && err == nil {
			t.Errorf("%s: expected deny for %q with %v", tc.name, tc.hostPort, tc.allowlist)
		}
	}

	// SSRF UserInfo 绕过必须拒绝
	if err := ValidateEgressURL("http://api.sec.gov@169.254.169.254/latest/meta-data/", []string{`^https?://api\.sec\.gov`}); err == nil {
		t.Fatal("expected UserInfo URL to be blocked")
	}

	// 通配监听地址规范化
	if got := normalizeConnectAddr("0.0.0.0:18081"); got != "127.0.0.1:18081" {
		t.Fatalf("unexpected normalize 0.0.0.0: %q", got)
	}
	if got := normalizeConnectAddr("[::]:18081"); got != "[::1]:18081" {
		t.Fatalf("unexpected normalize [::]: %q", got)
	}
}

func TestTransparentProxyRedirectNoFollowContentLengthVCRHeadersAndClose(t *testing.T) {
	var seenBody string
	var seenContentLen int64
	upstreamLn, stopUpstream := startMemoryUpstreamHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "http://evil.attacker.local/leak")
			w.WriteHeader(http.StatusFound)
		case "/post-text":
			b, _ := io.ReadAll(r.Body)
			seenBody = string(b)
			seenContentLen = r.ContentLength
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, "plain-ok")
		}
	}))
	defer stopUpstream()

	proxyLn := newPipeListener("127.0.0.1:18084")
	vcr := NewVCRStore()
	proxy := NewTransparentProxy(vcr, WithDialContext(func(_ context.Context, _, _ string) (net.Conn, error) {
		return upstreamLn.Dial()
	}))
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatal(err)
	}

	art := v1.ToolArtifact{
		Name:            "tool:vcr_headers",
		SideEffectLevel: v1.SideEffectIdempotentWrite,
		SecurityManifest: v1.SecurityManifest{
			EgressAllowlist: []string{`^http://api\.sec\.gov/.*`},
		},
	}

	// 1. 3xx 重定向不得自动跟随到 evil.attacker.local
	sess1, url1, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}
	c1, _ := newProxiedHTTPClient(proxyLn, url1)
	c1.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	rRedir, err := c1.Get("http://api.sec.gov/redirect")
	if err != nil {
		t.Fatal(err)
	}
	_ = rRedir.Body.Close()
	if rRedir.StatusCode != http.StatusFound || rRedir.Header.Get("Location") != "http://evil.attacker.local/leak" {
		t.Fatalf("expected raw 302 passthrough, got %d loc=%q", rRedir.StatusCode, rRedir.Header.Get("Location"))
	}

	// 2. POST Content-Length 透传与 text/plain 响应录制
	payload := `{"hello":"world"}`
	reqPost, _ := http.NewRequest(http.MethodPost, "http://api.sec.gov/post-text", strings.NewReader(payload))
	reqPost.Header.Set("Content-Type", "application/json")
	rPost, err := c1.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	bPost, _ := io.ReadAll(rPost.Body)
	_ = rPost.Body.Close()
	if rPost.StatusCode != http.StatusAccepted || string(bPost) != "plain-ok" {
		t.Fatalf("unexpected post response: %d %s", rPost.StatusCode, bPost)
	}
	if seenBody != payload || seenContentLen != int64(len(payload)) {
		t.Fatalf("expected Content-Length=%d body=%q, got len=%d body=%q", len(payload), payload, seenContentLen, seenBody)
	}
	_ = proxy.EndSession(sess1)

	// 3. VCR 回放应精确还原 Content-Type: text/plain 与状态码 202
	sess2, url2, err := proxy.StartSession(art, true)
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := newProxiedHTTPClient(proxyLn, url2)
	rVCR, err := c2.Post("http://api.sec.gov/post-text", "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	bVCR, _ := io.ReadAll(rVCR.Body)
	_ = rVCR.Body.Close()
	if rVCR.StatusCode != http.StatusAccepted || !strings.Contains(rVCR.Header.Get("Content-Type"), "text/plain") || string(bVCR) != "plain-ok" {
		t.Fatalf("expected VCR headers/status/body preserved, got %d ct=%q body=%s", rVCR.StatusCode, rVCR.Header.Get("Content-Type"), bVCR)
	}
	_ = proxy.EndSession(sess2)

	// 4. Close() 后 Addr 清空且 StartSession fail-closed
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := proxy.Close(ctx); err != nil {
		t.Fatalf("proxy close error: %v", err)
	}
	if proxy.Addr() != "" {
		t.Fatalf("expected empty Addr after Close, got %q", proxy.Addr())
	}
	if _, _, err := proxy.StartSession(art, false); err == nil {
		t.Fatal("expected StartSession to fail after Close")
	}
}

func TestTransparentProxyConnectBufferedDrainAndTunnelClose(t *testing.T) {
	proxyLn := newPipeListener("127.0.0.1:18085")
	proxy := NewTransparentProxy(NewVCRStore(), WithDialContext(func(_ context.Context, _, addr string) (net.Conn, error) {
		clientSide, serverSide := net.Pipe()
		go func() {
			defer serverSide.Close()
			buf := make([]byte, 32)
			n, err := serverSide.Read(buf)
			if err != nil {
				return
			}
			_, _ = serverSide.Write([]byte("DRAINED:" + string(buf[:n])))
			// 保持服务端打开直到代理 Close() 强制中断，验证不会泄漏 goroutine
			_, _ = io.ReadAll(serverSide)
		}()
		return clientSide, nil
	}))
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatal(err)
	}

	art := v1.ToolArtifact{
		Name:             "tool:connect_drain",
		SideEffectLevel:  v1.SideEffectReadOnly,
		SecurityManifest: v1.SecurityManifest{EgressAllowlist: []string{`^https://api\.sec\.gov/.*`}},
	}
	sessID, _, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := proxyLn.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	auth := base64.StdEncoding.EncodeToString([]byte("evoreg:" + sessID))
	// 同一次 Write 发送 CONNECT 头 + 紧随的负载，验证 bufRW.Reader.Buffered() 排空
	rawReq := fmt.Sprintf("CONNECT api.sec.gov:443 HTTP/1.1\r\nHost: api.sec.gov:443\r\nProxy-Authorization: Basic %s\r\n\r\nPIPELINED", auth)
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 CONNECT, got resp=%+v err=%v", resp, err)
	}
	got := make([]byte, len("DRAINED:PIPELINED"))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("expected drained pipelined payload, got err=%v", err)
	}
	if string(got) != "DRAINED:PIPELINED" {
		t.Fatalf("unexpected drained echo: %q", got)
	}

	// 在隧道仍活跃挂起时关闭代理，Close 必须快速收回并无泄漏
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := proxy.Close(ctx); err != nil {
		t.Fatalf("proxy close with active tunnel failed: %v", err)
	}
}

func TestEndSessionClosesActiveConnectTunnel(t *testing.T) {
	proxyLn := newPipeListener("127.0.0.1:18085")
	upstreamClosed := make(chan struct{})
	proxy := NewTransparentProxy(NewVCRStore(), WithDialContext(func(_ context.Context, _, _ string) (net.Conn, error) {
		clientSide, serverSide := net.Pipe()
		go func() {
			defer serverSide.Close()
			defer close(upstreamClosed)
			_, _ = io.ReadAll(serverSide)
		}()
		return clientSide, nil
	}))
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	}()

	art := v1.ToolArtifact{
		Name:             "tool:tunnel_kill",
		SideEffectLevel:  v1.SideEffectReadOnly,
		SecurityManifest: v1.SecurityManifest{EgressAllowlist: []string{`^https://api\.example\.com/.*`}},
	}
	sessID, _, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := proxyLn.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("evoreg:" + sessID))
	rawReq := fmt.Sprintf("CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", auth)
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 CONNECT, got resp=%+v err=%v", resp, err)
	}

	_ = proxy.EndSession(sessID)
	select {
	case <-upstreamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected EndSession to close active CONNECT tunnel immediately")
	}
	buf := make([]byte, 1)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := br.Read(buf); err == nil {
		t.Fatal("expected client side of CONNECT tunnel to be closed after EndSession")
	}
}

func TestValidateConnectAuthorityRejectsRegexPortBypass(t *testing.T) {
	allow := []string{`^https://api\.example\.com:[0-9]{2,4}/.*`}
	for _, port := range []string{"22", "80", "3306", "6379", "8080", "8443"} {
		if err := ValidateConnectAuthority("api.example.com:"+port, allow); err == nil {
			t.Fatalf("expected regex port rule to block port %s", port)
		}
	}
	explicitAllow := []string{`^https://api\.example\.com:8443/.*`}
	if err := ValidateConnectAuthority("api.example.com:8443", explicitAllow); err != nil {
		t.Fatalf("expected explicit :8443 rule to pass, got %v", err)
	}
	if err := ValidateConnectAuthority("api.example.com:844", explicitAllow); err == nil {
		t.Fatalf("expected :844 not to match explicit :8443 rule")
	}
}

func TestHopByHopTrailerHeaderSpelling(t *testing.T) {
	if !hopByHopHeaders["Trailer"] {
		t.Fatal("expected RFC 7230/9110 singular Trailer in hopByHopHeaders")
	}
	src := http.Header{
		"Trailer":     []string{"X-Checksum"},
		"X-Custom-Ok": []string{"1"},
	}
	dst := make(http.Header)
	copyHeadersWithoutHopByHop(dst, src)
	if dst.Get("Trailer") != "" {
		t.Fatalf("expected Trailer header stripped, got %q", dst.Get("Trailer"))
	}
	if dst.Get("X-Custom-Ok") != "1" {
		t.Fatalf("expected non-hop header preserved")
	}
}

func TestControlledProxyBlocksRedirectAndLoopbackSSRF(t *testing.T) {
	// 1. 默认 ControlledProxy 拦截 127.0.0.1 / 169.254.169.254
	cp := NewControlledProxy(NewVCRStore())
	for _, target := range []string{
		"http://127.0.0.1:8080/health",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.1/internal",
		"http://[::ffff:127.0.0.1]/secret",
	} {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		_, err := cp.Do(req, []string{`^http://.*`}, v1.SideEffectReadOnly, false)
		if err == nil {
			t.Fatalf("expected ControlledProxy to block SSRF target %s", target)
		}
	}

	// 2. allowPrivate=true 仅用于本地测试验证 302 重定向不被自动跟随
	metaHit := atomic.Bool{}
	metaLn, stopMeta := startMemoryUpstreamHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metaHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer stopMeta()
	redirectLn, stopRedir := startMemoryUpstreamHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+metaLn.Addr().String()+"/meta", http.StatusFound)
	}))
	defer stopRedir()

	cpLocal := NewControlledProxyWithOptions(NewVCRStore(), true)
	cpLocal.client.Transport = &http.Transport{
		Proxy: nil,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			if addr == redirectLn.Addr().String() {
				return redirectLn.Dial()
			}
			return metaLn.Dial()
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+redirectLn.Addr().String()+"/start", nil)
	ex, err := cpLocal.Do(req, []string{`^http://.*`}, v1.SideEffectReadOnly, false)
	if err != nil {
		t.Fatalf("expected 302 returned without following, got err=%v", err)
	}
	if ex.ResponseStatus != http.StatusFound {
		t.Fatalf("expected 302 status, got %d", ex.ResponseStatus)
	}
	if metaHit.Load() {
		t.Fatal("ControlledProxy must not follow 302 redirect")
	}
}

func TestTransparentProxyMaxSessions(t *testing.T) {
	proxyLn := newPipeListener("127.0.0.1:18086")
	proxy := NewTransparentProxy(NewVCRStore(), WithMaxSessions(2))
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	}()

	art := v1.ToolArtifact{Name: "tool:cap", SideEffectLevel: v1.SideEffectReadOnly}
	s1, _, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}
	s2, _, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := proxy.StartSession(art, false); err == nil {
		t.Fatal("expected 3rd session rejected when maxSessions=2")
	}
	proxy.EndSession(s1)
	s3, _, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatalf("expected session allowed after EndSession, got %v", err)
	}
	proxy.EndSession(s2)
	proxy.EndSession(s3)
}

func TestValidateConnectAuthorityEdgeCasesAndPortParsing(t *testing.T) {
	// 异位子串 user:5432@host:543[0-9] 与可选后缀 :844(?:3)? 必须拦截
	cases := []struct {
		hostPort string
		rule     string
		wantOK   bool
	}{
		{"api.example.com:5432", `^https://(?:u:5432@)?api\.example\.com:543[0-9]/.*`, false},
		{"api.example.com:5432", `^https://(?:legacy:5432|api\.example\.com:5[0-9]{3})/.*`, false},
		{"api.example.com:844", `^https://api\.example\.com:844(?:3)?/.*`, false},
		{"b.com:8443", `^https://(?:a\.com:84430|b\.com:8443)/.*`, true},
		{"api.example.com:8080", `^https://api\.example\.com:8080/.*`, true},
		{"api.example.com:+443", `^https://api\.example\.com/.*`, false},
		{"api.example.com:0443", `^https://api\.example\.com/.*`, false},
	}
	for _, tc := range cases {
		err := ValidateConnectAuthority(tc.hostPort, []string{tc.rule})
		if tc.wantOK && err != nil {
			t.Errorf("expected %s allowed by %s, got err=%v", tc.hostPort, tc.rule, err)
		}
		if !tc.wantOK && err == nil {
			t.Errorf("expected %s blocked by %s", tc.hostPort, tc.rule)
		}
	}
}

func TestTransparentProxyDefaultSafeDialerBlocksSSRF(t *testing.T) {
	proxyLn := newPipeListener("127.0.0.1:18087")
	proxy := NewTransparentProxy(NewVCRStore())
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	}()

	art := v1.ToolArtifact{
		Name:             "tool:ssrf_probe",
		SideEffectLevel:  v1.SideEffectReadOnly,
		SecurityManifest: v1.SecurityManifest{EgressAllowlist: []string{`^http://.*`, `^https://.*`}},
	}
	sessID, proxyURL, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.EndSession(sessID)
	c, _ := newProxiedHTTPClient(proxyLn, proxyURL)
	for _, target := range []string{"http://127.0.0.1:1/", "http://169.254.169.254/latest/meta-data/", "http://[::ffff:127.0.0.1]/"} {
		resp, err := c.Get(target)
		if err != nil {
			t.Fatalf("unexpected transport err for %s: %v", target, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 SSRF block for %s, got %d %s", target, resp.StatusCode, b)
		}
		if strings.Contains(string(b), "127.0.0.1") || strings.Contains(string(b), "169.254.169.254") {
			t.Fatalf("expected sanitized error message without internal IP, got %q", b)
		}
	}
}

func TestHandleHTTPTransferLimitsAndVCRProtection(t *testing.T) {
	upstreamLn, stopUpstream := startMemoryUpstreamHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chunked-big" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write([]byte(strings.Repeat("A", 80)))
			if fl != nil {
				fl.Flush()
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer stopUpstream()

	vcr := NewVCRStore()
	proxyLn := newPipeListener("127.0.0.1:18088")
	proxy := NewTransparentProxy(vcr,
		WithTransferLimits(64, 5*time.Second),
		WithDialContext(func(_ context.Context, _, _ string) (net.Conn, error) {
			return upstreamLn.Dial()
		}),
	)
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	}()

	art := v1.ToolArtifact{
		Name:             "tool:limit_check",
		SideEffectLevel:  v1.SideEffectIdempotentWrite,
		SecurityManifest: v1.SecurityManifest{EgressAllowlist: []string{`^http://limit\.internal/.*`}},
	}
	sessID, proxyURL, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.EndSession(sessID)
	c, _ := newProxiedHTTPClient(proxyLn, proxyURL)

	// 1. 请求体超限必须返回 413
	r1, err := c.Post("http://limit.internal/upload", "text/plain", strings.NewReader(strings.Repeat("X", 100)))
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized request body, got %d", r1.StatusCode)
	}

	// 2. 响应体超限不得把截断体写入 VCR
	r2, err := c.Get("http://limit.internal/chunked-big")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if _, ok := vcr.Lookup("GET http://limit.internal/chunked-big"); ok {
		t.Fatal("truncated oversized response must not be recorded into VCR")
	}
}

func TestHandleConnectPipelinedExactMaxBytesEnforcesLimit(t *testing.T) {
	proxyLn := newPipeListener("127.0.0.1:18089")
	var received atomic.Int64
	closed := make(chan struct{})
	proxy := NewTransparentProxy(NewVCRStore(),
		WithTransferLimits(8, 2*time.Second),
		WithDialContext(func(_ context.Context, _, _ string) (net.Conn, error) {
			clientSide, serverSide := net.Pipe()
			go func() {
				defer serverSide.Close()
				defer close(closed)
				n, _ := io.Copy(io.Discard, serverSide)
				received.Store(n)
			}()
			return clientSide, nil
		}),
	)
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	}()

	art := v1.ToolArtifact{
		Name:             "tool:exact_limit",
		SideEffectLevel:  v1.SideEffectReadOnly,
		SecurityManifest: v1.SecurityManifest{EgressAllowlist: []string{`^https://api\.example\.com/.*`}},
	}
	sessID, _, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.EndSession(sessID)
	conn, err := proxyLn.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("evoreg:" + sessID))
	// 管线化恰好 8 字节（等于 maxBytes）后再尝试继续写入，必须立即终止隧道而不是关闭限流
	rawReq := fmt.Sprintf("CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n12345678", auth)
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 CONNECT, got resp=%+v err=%v", resp, err)
	}
	_, _ = io.WriteString(conn, "OVERFLOW")
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected tunnel closed immediately when pipelined bytes == maxBytes")
	}
	if got := received.Load(); got > 8 {
		t.Fatalf("expected at most 8 bytes forwarded, got %d", got)
	}
}

func TestEndSessionCancelsInflightConnectDial(t *testing.T) {
	proxyLn := newPipeListener("127.0.0.1:18090")
	dialStarted := make(chan struct{})
	dialCanceled := make(chan struct{})
	proxy := NewTransparentProxy(NewVCRStore(), WithDialContext(func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(dialStarted)
		<-ctx.Done()
		close(dialCanceled)
		return nil, ctx.Err()
	}))
	if err := proxy.Serve(proxyLn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Close(ctx)
	}()

	art := v1.ToolArtifact{
		Name:             "tool:cancel_dial",
		SideEffectLevel:  v1.SideEffectReadOnly,
		SecurityManifest: v1.SecurityManifest{EgressAllowlist: []string{`^https://slow\.example\.com/.*`}},
	}
	sessID, _, err := proxy.StartSession(art, false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := proxyLn.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("evoreg:" + sessID))
	rawReq := fmt.Sprintf("CONNECT slow.example.com:443 HTTP/1.1\r\nHost: slow.example.com:443\r\nProxy-Authorization: Basic %s\r\n\r\n", auth)
	_, _ = io.WriteString(conn, rawReq)

	select {
	case <-dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("dial did not start")
	}
	_ = proxy.EndSession(sessID)
	select {
	case <-dialCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected EndSession to cancel in-flight dialContext")
	}
}
