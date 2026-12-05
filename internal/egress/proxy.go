package egress

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const defaultMaxBodyCapture = 16 * 1024

// VCRStore 为 idempotent_write / non_idempotent 工具在沙盒回放时提供外部 HTTP 响应录制与桩化，避免产生真实写副作用。
type VCRStore struct {
	mu      sync.RWMutex
	records map[string]v1.HTTPExchange
}

func NewVCRStore() *VCRStore {
	return &VCRStore{records: make(map[string]v1.HTTPExchange)}
}

func (v *VCRStore) Record(key string, ex v1.HTTPExchange) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.records[key] = cloneHTTPExchange(ex)
}

func (v *VCRStore) Lookup(key string) (v1.HTTPExchange, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	ex, ok := v.records[key]
	if !ok {
		return v1.HTTPExchange{}, false
	}
	return cloneHTTPExchange(ex), true
}

func cloneHTTPExchange(ex v1.HTTPExchange) v1.HTTPExchange {
	cp := ex
	if ex.RequestHeaders != nil {
		cp.RequestHeaders = make(map[string]string, len(ex.RequestHeaders))
		for k, val := range ex.RequestHeaders {
			cp.RequestHeaders[k] = val
		}
	}
	return cp
}

// ValidateEgressURL 作为 L2 零信任网络层核心校验函数，在真实发起出向连接前校验目标 URL 是否匹配白名单。
func ValidateEgressURL(rawURL string, allowlist []string) error {
	if len(allowlist) == 0 {
		return fmt.Errorf("egress denied: empty allowlist blocks %q", rawURL)
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("egress denied: invalid url %q", rawURL)
	}
	for _, pattern := range allowlist {
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue
		}
		if re.MatchString(rawURL) {
			return nil
		}
	}
	return fmt.Errorf("egress denied: url %q does not match any security_manifest allowlist rule", rawURL)
}

// ValidateConnectAuthority 针对 HTTPS CONNECT 隧道校验目标 host:port：
// 1. 拒绝纯 http:// 规则放行 CONNECT；
// 2. 提取协议后的 authority 正则段并全锚定匹配；
// 3. 若规则未显式声明端口，仅放行 443 端口，防止借 CONNECT 隧道穿透 SSH/内网任意端口。
func ValidateConnectAuthority(hostPort string, allowlist []string) error {
	if len(allowlist) == 0 {
		return fmt.Errorf("egress denied: empty allowlist blocks CONNECT %q", hostPort)
	}
	host, port, err := splitHostPortDefault443(hostPort)
	if err != nil {
		return fmt.Errorf("egress denied: invalid CONNECT authority %q: %w", hostPort, err)
	}

	for _, pattern := range allowlist {
		if _, err := regexp.Compile(pattern); err != nil {
			continue
		}
		authPat, ok := extractHTTPSAuthorityPattern(pattern)
		if !ok {
			continue
		}
		authRe, err := regexp.Compile("^(?:" + authPat + ")$")
		if err != nil {
			continue
		}
		if strings.Contains(authPat, ":") {
			if authRe.MatchString(net.JoinHostPort(host, port)) {
				return nil
			}
			// 兼容可选端口写法，如 api\.sec\.gov(?::443)?
			if port == "443" && authRe.MatchString(host) {
				return nil
			}
			continue
		}
		if port == "443" && authRe.MatchString(host) {
			return nil
		}
	}
	return fmt.Errorf("egress denied: CONNECT authority %q does not match any https security_manifest allowlist rule", net.JoinHostPort(host, port))
}

func splitHostPortDefault443(hostPort string) (string, string, error) {
	hp := strings.TrimSpace(hostPort)
	if hp == "" {
		return "", "", errors.New("empty host")
	}
	if !strings.Contains(hp, ":") || (strings.HasPrefix(hp, "[") && strings.HasSuffix(hp, "]")) {
		host := strings.TrimSuffix(strings.TrimPrefix(hp, "["), "]")
		if host == "" {
			return "", "", errors.New("empty host")
		}
		return host, "443", nil
	}
	host, port, err := net.SplitHostPort(hp)
	if err != nil {
		return "", "", err
	}
	if host == "" {
		return "", "", errors.New("empty host")
	}
	pNum, err := strconv.Atoi(port)
	if err != nil || pNum < 1 || pNum > 65535 {
		return "", "", fmt.Errorf("invalid port %q", port)
	}
	return host, port, nil
}

func extractHTTPSAuthorityPattern(pattern string) (string, bool) {
	p := strings.TrimSpace(pattern)
	p = strings.TrimPrefix(p, "^")
	var rest string
	switch {
	case strings.HasPrefix(p, `https://`):
		rest = p[len(`https://`):]
	case strings.HasPrefix(p, `https?://`):
		rest = p[len(`https?://`):]
	default:
		return "", false
	}

	// 找到第一个未转义的路径斜杠 '/' 或结尾 '$'
	escaped := false
	cut := len(rest)
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == '/' || ch == '$' {
			cut = i
			break
		}
	}
	authPat := rest[:cut]
	if authPat == "" {
		return "", false
	}
	return authPat, true
}

// ControlledProxy 封装受控 HTTP 客户端与代理能力：强控白名单、捕获异常响应报文、支持写操作 VCR 回放。
type ControlledProxy struct {
	client *http.Client
	vcr    *VCRStore
}

func NewControlledProxy(vcr *VCRStore) *ControlledProxy {
	if vcr == nil {
		vcr = NewVCRStore()
	}
	return &ControlledProxy{
		client: &http.Client{},
		vcr:    vcr,
	}
}

// Do 执行受控外部请求；当 replayVCR 为 true 且工具非只读时，直接返回录制的桩响应，杜绝测试污染外部系统。
func (p *ControlledProxy) Do(req *http.Request, allowlist []string, sideEffect v1.SideEffectLevel, replayVCR bool) (*v1.HTTPExchange, error) {
	rawURL := req.URL.String()
	if err := ValidateEgressURL(rawURL, allowlist); err != nil {
		return nil, err
	}

	vcrKey := req.Method + " " + rawURL
	if replayVCR && sideEffect != v1.SideEffectReadOnly {
		if stub, ok := p.vcr.Lookup(vcrKey); ok {
			cp := stub
			return &cp, nil
		}
		return nil, fmt.Errorf("vcr stub required for %s tool on %s (side-effect protection)", sideEffect, vcrKey)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, defaultMaxBodyCapture))
	ex := &v1.HTTPExchange{
		RequestMethod:      req.Method,
		RequestURL:         rawURL,
		ResponseStatus:     resp.StatusCode,
		ResponseBodySample: string(bodyBytes),
	}
	return ex, nil
}

// SessionSummary 汇总单个出向代理会话期间的抓包记录与安全阻断错误。
type SessionSummary struct {
	LastExchange *v1.HTTPExchange
	BlockedError string
	Exchanges    []v1.HTTPExchange
}

type proxySession struct {
	mu           sync.Mutex
	id           string
	artifact     v1.ToolArtifact
	replayVCR    bool
	exchanges    []v1.HTTPExchange
	blockedError string
}

func (s *proxySession) addExchange(ex v1.HTTPExchange) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.exchanges = append(s.exchanges, cloneHTTPExchange(ex))
}

func (s *proxySession) recordBlock(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blockedError == "" {
		s.blockedError = msg
	}
}

func (s *proxySession) summary() SessionSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := SessionSummary{
		BlockedError: s.blockedError,
		Exchanges:    make([]v1.HTTPExchange, len(s.exchanges)),
	}
	var lastErr *v1.HTTPExchange
	for i, ex := range s.exchanges {
		cp := cloneHTTPExchange(ex)
		out.Exchanges[i] = cp
		if cp.ResponseStatus >= 400 {
			tmp := cp
			lastErr = &tmp
		}
	}
	if lastErr != nil {
		out.LastExchange = lastErr
	} else if len(out.Exchanges) > 0 {
		tmp := out.Exchanges[len(out.Exchanges)-1]
		out.LastExchange = &tmp
	}
	return out
}

// ProxyOption 配置 TransparentProxy 行为（支持依赖注入内存传输层用于无网测试）。
type ProxyOption func(*TransparentProxy)

// WithDialContext 注入自定义拨号函数（用于内存 net.Pipe 测试或自定义出向网络拨号）。
func WithDialContext(fn func(ctx context.Context, network, addr string) (net.Conn, error)) ProxyOption {
	return func(p *TransparentProxy) {
		p.dialContext = fn
	}
}

// WithMaxBodyCapture 设置抓包响应体最大采样字节数（默认 16KB）。
func WithMaxBodyCapture(n int) ProxyOption {
	return func(p *TransparentProxy) {
		if n > 0 {
			p.maxBodyCapture = n
		}
	}
}

// TransparentProxy 是独立监听的 HTTP/HTTPS CONNECT 透明出向代理，
// 为沙盒与生产子进程提供按会话隔离的 L2 白名单强阻断、4xx/5xx 抓包与非只读 VCR 录制回放。
type TransparentProxy struct {
	mu             sync.RWMutex
	vcr            *VCRStore
	sessions       map[string]*proxySession
	dialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	maxBodyCapture int
	httpClient     *http.Client
	server         *http.Server
	listener       net.Listener
	addr           string
}

// NewTransparentProxy 创建透明出向代理实例。
func NewTransparentProxy(vcr *VCRStore, opts ...ProxyOption) *TransparentProxy {
	if vcr == nil {
		vcr = NewVCRStore()
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	p := &TransparentProxy{
		vcr:            vcr,
		sessions:       make(map[string]*proxySession),
		dialContext:    dialer.DialContext,
		maxBodyCapture: defaultMaxBodyCapture,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	tr := &http.Transport{
		Proxy:               nil, // 显式置 nil 防止继承环境 HTTP_PROXY 造成代理自环
		DialContext:         p.dialContext,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	p.httpClient = &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// 不在代理侧自动跟随重定向，将 3xx 原样透传给调用方以防跨域名重定向绕过白名单
			return http.ErrUseLastResponse
		},
	}
	return p
}

// Start 在指定 TCP 地址启动独立监听（支持 ":0" 随机端口）。
func (p *TransparentProxy) Start(listenAddr string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	return p.Serve(ln)
}

// Serve 在传入的 net.Listener 上启动代理服务（后台异步运行）。
func (p *TransparentProxy) Serve(ln net.Listener) error {
	p.mu.Lock()
	if p.server != nil {
		p.mu.Unlock()
		return errors.New("transparent proxy already started")
	}
	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}
	p.server = srv
	p.listener = ln
	p.addr = ln.Addr().String()
	p.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// Addr 返回当前监听地址。
func (p *TransparentProxy) Addr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.addr
}

// Close 优雅关闭代理服务与连接池。
func (p *TransparentProxy) Close(ctx context.Context) error {
	p.mu.Lock()
	srv := p.server
	p.server = nil
	p.listener = nil
	p.mu.Unlock()

	if tr, ok := p.httpClient.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	if srv != nil {
		return srv.Shutdown(ctx)
	}
	return nil
}

// StartSession 为单次执行分配加密随机代理凭证并返回带 Basic 认证信息的代理 URL。
func (p *TransparentProxy) StartSession(artifact v1.ToolArtifact, replayVCR bool) (sessionID, proxyURL string, err error) {
	addr := p.Addr()
	if addr == "" {
		return "", "", errors.New("transparent proxy not started")
	}
	token, err := generateSessionToken()
	if err != nil {
		return "", "", err
	}
	p.mu.Lock()
	p.sessions[token] = &proxySession{
		id:        token,
		artifact:  artifact,
		replayVCR: replayVCR,
	}
	p.mu.Unlock()
	return token, fmt.Sprintf("http://evoreg:%s@%s", token, addr), nil
}

// EndSession 结束会话并原子回收抓包历史与阻断原因（LastExchange 优先返回 4xx/5xx 异常样本）。
func (p *TransparentProxy) EndSession(sessionID string) SessionSummary {
	p.mu.Lock()
	sess, ok := p.sessions[sessionID]
	if ok {
		delete(p.sessions, sessionID)
	}
	p.mu.Unlock()
	if !ok {
		return SessionSummary{}
	}
	return sess.summary()
}

// ServeHTTP 实现 HTTP 正向代理与 HTTPS CONNECT 隧道转发。
func (p *TransparentProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sess, ok := p.authenticateSession(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="EvoRegistry Egress"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, sess)
		return
	}
	p.handleHTTP(w, r, sess)
}

func (p *TransparentProxy) authenticateSession(r *http.Request) (*proxySession, bool) {
	auth := r.Header.Get("Proxy-Authorization")
	if auth == "" {
		return nil, false
	}
	const prefix = "Basic "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[len(prefix):]))
	if err != nil {
		return nil, false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok || user != "evoreg" || pass == "" {
		return nil, false
	}
	p.mu.RLock()
	sess, exists := p.sessions[pass]
	p.mu.RUnlock()
	return sess, exists
}

func (p *TransparentProxy) handleHTTP(w http.ResponseWriter, r *http.Request, sess *proxySession) {
	rawURL := r.URL.String()
	if r.URL.Scheme == "" && r.Host != "" {
		rawURL = "http://" + r.Host + r.URL.RequestURI()
	}
	if err := ValidateEgressURL(rawURL, sess.artifact.SecurityManifest.EgressAllowlist); err != nil {
		sess.recordBlock(err.Error())
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	vcrKey := r.Method + " " + rawURL
	if sess.replayVCR && sess.artifact.SideEffectLevel != v1.SideEffectReadOnly {
		stub, ok := p.vcr.Lookup(vcrKey)
		if !ok {
			msg := fmt.Sprintf("vcr stub required for %s tool on %s (side-effect protection)", sess.artifact.SideEffectLevel, vcrKey)
			sess.recordBlock(msg)
			http.Error(w, msg, http.StatusForbidden)
			return
		}
		sess.addExchange(stub)
		status := stub.ResponseStatus
		if status <= 0 {
			status = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-EvoRegistry-VCR", "replayed")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, stub.ResponseBodySample)
		return
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, rawURL, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	copyHeadersWithoutHopByHop(outReq.Header, r.Header)
	reqHeaderSnap := flattenHeaders(outReq.Header)

	resp, err := p.httpClient.Do(outReq)
	if err != nil {
		http.Error(w, "upstream egress failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeadersWithoutHopByHop(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	var sampleBuf bytes.Buffer
	capWriter := &cappedWriter{buf: &sampleBuf, limit: p.maxBodyCapture}
	_, _ = io.Copy(io.MultiWriter(w, capWriter), resp.Body)

	ex := v1.HTTPExchange{
		RequestMethod:      r.Method,
		RequestURL:         rawURL,
		RequestHeaders:     reqHeaderSnap,
		ResponseStatus:     resp.StatusCode,
		ResponseBodySample: sampleBuf.String(),
	}
	sess.addExchange(ex)

	// 非只读工具在生产或录制执行期自动录制 VCR 响应供后续沙盒无副作用回放
	if !sess.replayVCR && sess.artifact.SideEffectLevel != v1.SideEffectReadOnly {
		p.vcr.Record(vcrKey, ex)
	}
}

func (p *TransparentProxy) handleConnect(w http.ResponseWriter, r *http.Request, sess *proxySession) {
	if sess.replayVCR && sess.artifact.SideEffectLevel != v1.SideEffectReadOnly {
		msg := fmt.Sprintf("vcr replay blocks CONNECT tunnel for %s tool on %s (side-effect protection)", sess.artifact.SideEffectLevel, r.Host)
		sess.recordBlock(msg)
		http.Error(w, msg, http.StatusForbidden)
		return
	}
	if err := ValidateConnectAuthority(r.Host, sess.artifact.SecurityManifest.EgressAllowlist); err != nil {
		sess.recordBlock(err.Error())
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	host, port, err := splitHostPortDefault443(r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	targetAddr := net.JoinHostPort(host, port)

	upstreamConn, err := p.dialContext(r.Context(), "tcp", targetAddr)
	if err != nil {
		http.Error(w, "connect upstream failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		http.Error(w, "proxy response writer does not support hijack", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hijacker.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = upstreamConn.Close()
		_ = clientConn.Close()
		return
	}

	sess.addExchange(v1.HTTPExchange{
		RequestMethod:  http.MethodConnect,
		RequestURL:     "https://" + targetAddr,
		ResponseStatus: http.StatusOK,
	})

	var wg sync.WaitGroup
	wg.Add(2)

	// 客户端 -> 上游（先排空 Hijack 前可能已经读入 bufio.Reader 的数据）
	go func() {
		defer wg.Done()
		if bufRW != nil && bufRW.Reader.Buffered() > 0 {
			buffered := make([]byte, bufRW.Reader.Buffered())
			n, _ := io.ReadFull(bufRW.Reader, buffered)
			if n > 0 {
				_, _ = upstreamConn.Write(buffered[:n])
			}
		}
		_, _ = io.Copy(upstreamConn, clientConn)
		closeWrite(upstreamConn)
	}()

	// 上游 -> 客户端
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstreamConn)
		closeWrite(clientConn)
	}()

	wg.Wait()
	_ = upstreamConn.Close()
	_ = clientConn.Close()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Proxy-Connection":    true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func copyHeadersWithoutHopByHop(dst, src http.Header) {
	dynamicHop := make(map[string]bool)
	for _, connVal := range src.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(field)); f != "" {
				dynamicHop[f] = true
			}
		}
	}
	for k, vals := range src {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if hopByHopHeaders[ck] || dynamicHop[ck] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func flattenHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vals := range h {
		out[k] = strings.Join(vals, ", ")
	}
	return out
}

type cappedWriter struct {
	buf   *bytes.Buffer
	limit int
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if c.limit > c.buf.Len() {
		remain := c.limit - c.buf.Len()
		if len(p) <= remain {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:remain])
		}
	}
	return len(p), nil
}

func generateSessionToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
