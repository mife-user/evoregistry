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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const (
	defaultMaxBodyCapture = 16 * 1024
	maxVCRBodyBytes       = 1 << 20 // 1MB VCR 响应体录制上限
)

type vcrEntry struct {
	exchange v1.HTTPExchange
	headers  http.Header
	body     []byte
}

// VCRPersistence 抽象持久化 VCR 存储后端（避免与 internal/store 循环依赖）。
type VCRPersistence interface {
	PutVCRCassette(c v1.VCRCassette) error
	GetVCRCassette(key string) (v1.VCRCassette, bool)
	ListVCRCassettes() []v1.VCRCassette
	DeleteVCRCassette(key string) error
}

// VCRStore 为 idempotent_write / non_idempotent 工具在沙盒回放时提供外部 HTTP 响应录制与桩化，避免产生真实写副作用。
type VCRStore struct {
	mu          sync.RWMutex
	records     map[string]vcrEntry
	persistence VCRPersistence
}

func NewVCRStore() *VCRStore {
	return &VCRStore{records: make(map[string]vcrEntry)}
}

// NewPersistentVCRStore 创建绑定持久化后端的 VCRStore，并在启动时自动加载已有 cassette。
func NewPersistentVCRStore(p VCRPersistence) *VCRStore {
	s := &VCRStore{
		records:     make(map[string]vcrEntry),
		persistence: p,
	}
	if p != nil {
		for _, c := range p.ListVCRCassettes() {
			var body []byte
			if c.ResponseBodyB64 != "" {
				if decoded, err := base64.StdEncoding.DecodeString(c.ResponseBodyB64); err == nil {
					if len(decoded) > maxVCRBodyBytes {
						decoded = decoded[:maxVCRBodyBytes]
					}
					body = decoded
				}
			}
			var hdr http.Header
			if len(c.ResponseHeaders) > 0 {
				hdr = make(http.Header, len(c.ResponseHeaders))
				for k, vals := range c.ResponseHeaders {
					hdr[k] = append([]string(nil), vals...)
				}
			}
			s.records[c.Key] = vcrEntry{
				exchange: v1.HTTPExchange{
					RequestMethod:      c.Method,
					RequestURL:         c.URL,
					RequestHeaders:     c.RequestHeaders,
					ResponseStatus:     c.StatusCode,
					ResponseBodySample: string(body),
				},
				headers: hdr,
				body:    body,
			}
		}
	}
	return s
}

func (v *VCRStore) Record(key string, ex v1.HTTPExchange) {
	v.RecordFull(key, ex, nil, []byte(ex.ResponseBodySample))
}

// RecordFull 记录包含响应头与完整响应体的 VCR 桩条目（敏感头自动脱敏并同步持久化）。
func (v *VCRStore) RecordFull(key string, ex v1.HTTPExchange, headers http.Header, body []byte) {
	v.RecordCassette(key, "", "", ex, headers, body)
}

// RecordCassette 录制并脱敏持久化完整 VCR cassette。
func (v *VCRStore) RecordCassette(key, toolName, contentHash string, ex v1.HTTPExchange, headers http.Header, body []byte) {
	_ = v.RecordCassetteErr(key, toolName, contentHash, ex, headers, body)
}

// RecordCassetteErr 录制、脱敏并持久化 VCR cassette，持久化失败时返回错误且不污染内存缓存。
func (v *VCRStore) RecordCassetteErr(key, toolName, contentHash string, ex v1.HTTPExchange, headers http.Header, body []byte) error {
	sanitizedEx := cloneHTTPExchange(ex)
	sanitizedEx.RequestHeaders = redactHeaderMap(sanitizedEx.RequestHeaders)
	sanitizedEx.RequestURL = redactURLQuery(sanitizedEx.RequestURL)
	if len(sanitizedEx.ResponseBodySample) > defaultMaxBodyCapture {
		sanitizedEx.ResponseBodySample = sanitizedEx.ResponseBodySample[:defaultMaxBodyCapture]
	}

	sanitizedKey := redactVCRKey(key)

	var hdrCopy http.Header
	if headers != nil {
		hdrCopy = redactHTTPHeader(headers)
	}
	var bodyCopy []byte
	if len(body) > 0 {
		if len(body) > maxVCRBodyBytes {
			body = body[:maxVCRBodyBytes]
		}
		bodyCopy = make([]byte, len(body))
		copy(bodyCopy, body)
	}

	v.mu.RLock()
	pers := v.persistence
	v.mu.RUnlock()

	if pers != nil {
		var respHdr map[string][]string
		if hdrCopy != nil {
			respHdr = map[string][]string(hdrCopy.Clone())
		}
		if err := pers.PutVCRCassette(v1.VCRCassette{
			Key:             sanitizedKey,
			ToolName:        toolName,
			ContentHash:     contentHash,
			Method:          sanitizedEx.RequestMethod,
			URL:             sanitizedEx.RequestURL,
			StatusCode:      sanitizedEx.ResponseStatus,
			RequestHeaders:  sanitizedEx.RequestHeaders,
			ResponseHeaders: respHdr,
			ResponseBodyB64: base64.StdEncoding.EncodeToString(bodyCopy),
			RecordedAt:      time.Now().UTC(),
		}); err != nil {
			return err
		}
	}

	v.mu.Lock()
	v.records[sanitizedKey] = vcrEntry{
		exchange: sanitizedEx,
		headers:  hdrCopy,
		body:     bodyCopy,
	}
	v.mu.Unlock()
	return nil
}

// Delete 删除指定 key 的 VCR 桩及持久化记录。
func (v *VCRStore) Delete(key string) error {
	v.mu.Lock()
	delete(v.records, key)
	pers := v.persistence
	v.mu.Unlock()
	if pers != nil {
		return pers.DeleteVCRCassette(key)
	}
	return nil
}

// ListCassettes 返回当前所有已录制 VCR cassette 快照。
func (v *VCRStore) ListCassettes() []v1.VCRCassette {
	v.mu.RLock()
	pers := v.persistence
	if pers != nil {
		v.mu.RUnlock()
		return pers.ListVCRCassettes()
	}
	out := make([]v1.VCRCassette, 0, len(v.records))
	for k, ent := range v.records {
		var respHdr map[string][]string
		if ent.headers != nil {
			respHdr = map[string][]string(ent.headers.Clone())
		}
		out = append(out, v1.VCRCassette{
			Key:             k,
			Method:          ent.exchange.RequestMethod,
			URL:             ent.exchange.RequestURL,
			StatusCode:      ent.exchange.ResponseStatus,
			RequestHeaders:  cloneHTTPExchange(ent.exchange).RequestHeaders,
			ResponseHeaders: respHdr,
			ResponseBodyB64: base64.StdEncoding.EncodeToString(ent.body),
		})
	}
	v.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func isSensitiveHeader(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	return lk == "authorization" || lk == "proxy-authorization" || lk == "cookie" ||
		lk == "set-cookie" || lk == "x-api-key" || lk == "api-key" || lk == "apikey" ||
		lk == "x-auth-token" || lk == "x-session-key" ||
		strings.Contains(lk, "secret") || strings.Contains(lk, "token") ||
		strings.Contains(lk, "signature") || strings.Contains(lk, "password") ||
		strings.Contains(lk, "credential")
}

func isSensitiveQueryParam(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	return lk == "token" || lk == "access_token" || lk == "api_key" || lk == "apikey" ||
		lk == "secret" || lk == "key" || lk == "sig" || lk == "signature" ||
		lk == "auth" || lk == "password" || lk == "credential" ||
		strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "api_key")
}

func redactURLQuery(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	changed := false
	if u.User != nil {
		u.User = url.UserPassword("REDACTED", "REDACTED")
		changed = true
	}
	q := u.Query()
	for k := range q {
		if isSensitiveQueryParam(k) {
			q.Set(k, "<REDACTED_SECRET>")
			changed = true
		}
	}
	if !changed {
		return rawURL
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func redactVCRKey(key string) string {
	method, rest, ok := strings.Cut(key, " ")
	if !ok {
		return key
	}
	return method + " " + redactURLQuery(rest)
}

func redactHeaderMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, val := range in {
		if isSensitiveHeader(k) {
			out[k] = "<REDACTED_SECRET>"
		} else {
			out[k] = val
		}
	}
	return out
}

func redactHTTPHeader(in http.Header) http.Header {
	if in == nil {
		return nil
	}
	out := in.Clone()
	for k := range out {
		if isSensitiveHeader(k) {
			out[k] = []string{"<REDACTED_SECRET>"}
		}
	}
	return out
}

func (v *VCRStore) Lookup(key string) (v1.HTTPExchange, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	ent, ok := v.records[key]
	if !ok {
		return v1.HTTPExchange{}, false
	}
	return cloneHTTPExchange(ent.exchange), true
}

func (v *VCRStore) lookupFull(key string) (vcrEntry, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	ent, ok := v.records[key]
	if !ok {
		return vcrEntry{}, false
	}
	cp := vcrEntry{
		exchange: cloneHTTPExchange(ent.exchange),
	}
	if ent.headers != nil {
		cp.headers = ent.headers.Clone()
	}
	if len(ent.body) > 0 {
		cp.body = make([]byte, len(ent.body))
		copy(cp.body, ent.body)
	}
	return cp, true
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
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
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
// 2. 结合括号深度与字符类状态安全提取协议后的 authority 正则段；
// 3. 端口 443 默认允许匹配主机或 host:443；非 443 端口仅当规则显式约束端口且拒绝哨兵端口与裸主机时才放行。
func ValidateConnectAuthority(hostPort string, allowlist []string) error {
	if len(allowlist) == 0 {
		return fmt.Errorf("egress denied: empty allowlist blocks CONNECT %q", hostPort)
	}
	host, port, err := splitHostPortDefault443(hostPort)
	if err != nil {
		return fmt.Errorf("egress denied: invalid CONNECT authority %q: %w", hostPort, err)
	}

	hostToken := host
	if strings.Contains(host, ":") {
		hostToken = "[" + host + "]"
	}
	hostWithPort := net.JoinHostPort(host, port)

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
		if port == "443" {
			if authRe.MatchString(hostToken) || authRe.MatchString(hostWithPort) {
				return nil
			}
			continue
		}
		// 非 443 端口防绕过：规则必须显式匹配目标 host:port，且不得靠 .* / [^/]+ 等通配匹配哨兵端口或裸主机
		if authRe.MatchString(hostWithPort) &&
			!authRe.MatchString(hostToken) &&
			!authRe.MatchString(net.JoinHostPort(host, "65534")) &&
			!authRe.MatchString(net.JoinHostPort(host, "1")) {
			return nil
		}
	}
	return fmt.Errorf("egress denied: CONNECT authority %q does not match any https security_manifest allowlist rule", hostWithPort)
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

	// 追踪转义、字符类 [...] 与括号深度 (...)，避免被 [^/] 或 (?:/v1/.*)? 等正则截断破坏。
	escaped := false
	inClass := false
	parenDepth := 0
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
		if inClass {
			if ch == ']' {
				inClass = false
			}
			continue
		}
		switch ch {
		case '[':
			inClass = true
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '|':
			if parenDepth == 0 {
				// 拒绝未括起的顶层多分支（如 https://a.com|http://evil.com/）
				return "", false
			}
		case '/', '$', '#':
			if parenDepth == 0 {
				cut = i
				goto done
			}
		}
	}

done:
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
	activeConns    map[net.Conn]struct{}
	dialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	maxBodyCapture int
	httpClient     *http.Client
	server         *http.Server
	addr           string
	serveDone      chan struct{}
	tunnelWG       sync.WaitGroup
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
		activeConns:    make(map[net.Conn]struct{}),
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
	if err := p.Serve(ln); err != nil {
		_ = ln.Close()
		return err
	}
	return nil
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
	done := make(chan struct{})
	p.server = srv
	p.addr = normalizeConnectAddr(ln.Addr().String())
	p.serveDone = done
	p.mu.Unlock()

	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	return nil
}

func normalizeConnectAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	switch host {
	case "", "0.0.0.0":
		return net.JoinHostPort("127.0.0.1", port)
	case "::", "[::]":
		return net.JoinHostPort("::1", port)
	default:
		return addr
	}
}

// Addr 返回可供本地客户端连接的规范化监听地址（未启动或已关闭时返回空串）。
func (p *TransparentProxy) Addr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.addr
}

// Close 优雅关闭代理服务、活跃会话与已被 Hijack 的 CONNECT 隧道连接。
func (p *TransparentProxy) Close(ctx context.Context) error {
	p.mu.Lock()
	srv := p.server
	done := p.serveDone
	p.server = nil
	p.addr = ""
	p.serveDone = nil
	clear(p.sessions)

	conns := make([]net.Conn, 0, len(p.activeConns))
	for c := range p.activeConns {
		conns = append(conns, c)
	}
	p.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}

	if tr, ok := p.httpClient.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}

	var err error
	if srv != nil {
		if err = srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
	}

	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}

	wgDone := make(chan struct{})
	go func() {
		p.tunnelWG.Wait()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-ctx.Done():
	}
	return err
}

func (p *TransparentProxy) trackConnsAndTunnel(cs ...net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.server == nil {
		return false
	}
	for _, c := range cs {
		p.activeConns[c] = struct{}{}
	}
	p.tunnelWG.Add(1)
	return true
}

func (p *TransparentProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.activeConns, c)
	p.mu.Unlock()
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
	if p.addr == "" || p.server == nil {
		p.mu.Unlock()
		return "", "", errors.New("transparent proxy not started")
	}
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

	vcrKey := redactVCRKey(r.Method + " " + rawURL)
	if sess.replayVCR && sess.artifact.SideEffectLevel != v1.SideEffectReadOnly {
		ent, ok := p.vcr.lookupFull(vcrKey)
		if !ok {
			msg := fmt.Sprintf("vcr stub required for %s tool on %s (side-effect protection)", sess.artifact.SideEffectLevel, vcrKey)
			sess.recordBlock(msg)
			http.Error(w, msg, http.StatusForbidden)
			return
		}
		sess.addExchange(ent.exchange)
		status := ent.exchange.ResponseStatus
		if status <= 0 {
			status = http.StatusOK
		}
		if ent.headers != nil {
			copyHeadersWithoutHopByHop(w.Header(), ent.headers)
		} else if status != http.StatusNoContent && status != http.StatusNotModified {
			w.Header().Set("Content-Type", "application/json")
		}
		w.Header().Set("X-EvoRegistry-VCR", "replayed")
		w.WriteHeader(status)
		if status != http.StatusNoContent && status != http.StatusNotModified {
			if len(ent.body) > 0 {
				_, _ = w.Write(ent.body)
			} else if ent.exchange.ResponseBodySample != "" {
				_, _ = io.WriteString(w, ent.exchange.ResponseBodySample)
			}
		}
		return
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, rawURL, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if r.ContentLength >= 0 && r.Body != http.NoBody {
		outReq.ContentLength = r.ContentLength
	}
	copyHeadersWithoutHopByHop(outReq.Header, r.Header)
	reqHeaderSnap := flattenHeaders(outReq.Header)

	resp, err := p.httpClient.Do(outReq)
	if err != nil {
		sess.addExchange(v1.HTTPExchange{
			RequestMethod:      r.Method,
			RequestURL:         rawURL,
			RequestHeaders:     reqHeaderSnap,
			ResponseStatus:     http.StatusBadGateway,
			ResponseBodySample: err.Error(),
		})
		http.Error(w, "upstream egress failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeadersWithoutHopByHop(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	var sampleBuf bytes.Buffer
	capWriter := &cappedWriter{buf: &sampleBuf, limit: p.maxBodyCapture}
	needFullVCR := !sess.replayVCR && sess.artifact.SideEffectLevel != v1.SideEffectReadOnly
	var vcrBuf bytes.Buffer
	var vcrCap *cappedWriter

	writers := []io.Writer{w, capWriter}
	if needFullVCR {
		vcrCap = &cappedWriter{buf: &vcrBuf, limit: maxVCRBodyBytes}
		writers = append(writers, vcrCap)
	}
	_, copyErr := io.Copy(io.MultiWriter(writers...), resp.Body)

	ex := v1.HTTPExchange{
		RequestMethod:      r.Method,
		RequestURL:         rawURL,
		RequestHeaders:     reqHeaderSnap,
		ResponseStatus:     resp.StatusCode,
		ResponseBodySample: sampleBuf.String(),
	}
	sess.addExchange(ex)

	// 仅在完整读取成功且未超截断上限时录制 VCR 响应，防止残缺/截断体污染回放桩
	if needFullVCR && copyErr == nil && vcrCap != nil && !vcrCap.truncated {
		p.vcr.RecordCassette(vcrKey, sess.artifact.Name, sess.artifact.ContentHash, ex, resp.Header, vcrBuf.Bytes())
	}
}

func (p *TransparentProxy) handleConnect(w http.ResponseWriter, r *http.Request, sess *proxySession) {
	if strings.HasPrefix(r.RequestURI, "/") {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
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
		sess.addExchange(v1.HTTPExchange{
			RequestMethod:      http.MethodConnect,
			RequestURL:         "https://" + targetAddr,
			ResponseStatus:     http.StatusBadGateway,
			ResponseBodySample: err.Error(),
		})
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

	if !p.trackConnsAndTunnel(clientConn, upstreamConn) {
		_ = upstreamConn.Close()
		_ = clientConn.Close()
		return
	}

	go func() {
		defer p.tunnelWG.Done()
		defer p.untrackConn(clientConn)
		defer p.untrackConn(upstreamConn)
		defer upstreamConn.Close()
		defer clientConn.Close()

		var wg sync.WaitGroup
		wg.Add(2)

		// 客户端 -> 上游（先排空 Hijack 前可能已缓冲的字节）
		go func() {
			defer wg.Done()
			if bufRW != nil && bufRW.Reader.Buffered() > 0 {
				buffered := make([]byte, bufRW.Reader.Buffered())
				n, readErr := io.ReadFull(bufRW.Reader, buffered)
				if n > 0 {
					if _, writeErr := upstreamConn.Write(buffered[:n]); writeErr != nil {
						closeWrite(upstreamConn)
						return
					}
				}
				if readErr != nil {
					closeWrite(upstreamConn)
					return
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
	}()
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
	buf       *bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.limit > c.buf.Len() {
		remain := c.limit - c.buf.Len()
		if len(p) <= remain {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:remain])
			c.truncated = true
		}
	} else {
		c.truncated = true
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
