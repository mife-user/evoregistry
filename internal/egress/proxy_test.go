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
