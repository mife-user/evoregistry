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
	"net/netip"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/internal/netsec"
	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

const (
	defaultMaxBodyCapture    = 16 * 1024
	maxVCRBodyBytes          = 1 << 20 // 1MB VCR 响应体录制上限
	defaultMaxSessions       = 4096
	defaultMaxTransferBytes  = 64 << 20 // 64MB 单方向传输流量上限
	defaultTunnelIdleTimeout = 60 * time.Second
	defaultMaxTunnelDuration = 5 * time.Minute
	defaultProxyHTTPTimeout  = 30 * time.Second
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
	q, qErr := url.ParseQuery(u.RawQuery)
	if qErr != nil && u.RawQuery != "" {
		// 畸形查询串（如分号分隔 token=secret）：Fail-Safe 整体脱敏防止绕过
		u.RawQuery = "<REDACTED_MALFORMED_QUERY>"
		changed = true
	} else {
		for k := range q {
			if isSensitiveQueryParam(k) {
				q.Set(k, "<REDACTED_SECRET>")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	if !changed {
		return rawURL
	}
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

const maxAuthorityBranches = 128

// isLiteralNon443PortAllowed 确保非 443 端口规则中存在明确绑定在 authority 末尾的纯字面 ":<port>"，
// 拒绝 [0-9]{2,4}、可选后缀 :844(?:3)? 及 user:5432@host 异位子串绕过，并避免多分支前项掩盖合法分支。
func isLiteralNon443PortAllowed(authPat, hostToken, port string) bool {
	branches := splitAuthorityBranches(authPat)
	if len(branches) > maxAuthorityBranches {
		return false
	}
	needle := ":" + port
	for _, br := range branches {
		br = strings.TrimSpace(br)
		if br == "" || !strings.HasSuffix(br, needle) {
			continue
		}
		// 剥离末尾字面 ":<port>" 后，前部必须能单独匹配目标 hostToken（且不能含有未闭合的 user:pass@）
		hostPart := br[:len(br)-len(needle)]
		if hostPart == "" {
			continue
		}
		// 禁止端口紧邻前部的可选/分组修饰造成歧义（例如 (?:a:8443)? 已被剥离外层括号后不会命中）
		re, err := regexp.Compile("^(?:" + hostPart + ")$")
		if err != nil {
			continue
		}
		if re.MatchString(hostToken) {
			return true
		}
	}
	return false
}

// splitAuthorityBranches 以单遍 O(N) 栈匹配展开 authority 正则中的顶层分组与 | 分支（用于结构化验证字面端口）。
func splitAuthorityBranches(pat string) []string {
	p := strings.TrimSpace(pat)
	if strings.HasPrefix(p, "(") && strings.HasSuffix(p, ")") {
		matchClose := make([]int, len(p))
		for i := range matchClose {
			matchClose[i] = -1
		}
		escaped := false
		inClass := false
		var stack []int
		for i := 0; i < len(p); i++ {
			ch := p[i]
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
				stack = append(stack, i)
			case ')':
				if len(stack) > 0 {
					open := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					matchClose[open] = i
				}
			}
		}
		lo, hi := 0, len(p)
		for lo < hi {
			sub := strings.TrimSpace(p[lo:hi])
			if sub == "" {
				break
			}
			// 推进 lo/hi 对齐 TrimSpace 后的边界
			for lo < hi && isASCIIWhitespace(p[lo]) {
				lo++
			}
			for hi > lo && isASCIIWhitespace(p[hi-1]) {
				hi--
			}
			if hi-lo < 2 || p[lo] != '(' || matchClose[lo] != hi-1 {
				break
			}
			if lo+3 <= hi && strings.HasPrefix(p[lo:hi], "(?:") {
				lo += 3
			} else {
				lo++
			}
			hi--
		}
		p = strings.TrimSpace(p[lo:hi])
	}
	var out []string
	escaped := false
	inClass := false
	depth := 0
	start := 0
	for i := 0; i < len(p); i++ {
		ch := p[i]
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
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '|':
			if depth == 0 {
				out = append(out, p[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, p[start:])
	return out
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// ValidateConnectAuthority 针对 HTTPS CONNECT 隧道校验目标 host:port：
// 1. 拒绝纯 http:// 规则放行 CONNECT；
// 2. 结合括号深度与字符类状态安全提取协议后的 authority 正则段；
// 3. 端口 443 默认允许匹配主机或 host:443；非 443 端口仅当规则分支显式以纯字面 :<port> 结尾且不匹配裸主机或其他哨兵端口时才放行。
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
	sentinelPorts := []string{"65534", "1", "22", "80", "3306", "6379", "8080"}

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
		// 非 443 端口防绕过：规则分支必须显式以纯字面 :port 结尾且匹配 hostToken，并拒绝通配匹配裸主机及其他哨兵端口
		if !authRe.MatchString(hostWithPort) || !isLiteralNon443PortAllowed(authPat, hostToken, port) || authRe.MatchString(hostToken) {
			continue
		}
		matchedSentinel := false
		for _, sp := range sentinelPorts {
			if sp == port {
				continue
			}
			if authRe.MatchString(net.JoinHostPort(host, sp)) {
				matchedSentinel = true
				break
			}
		}
		if !matchedSentinel {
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
	if strings.HasPrefix(hp, "[") && strings.HasSuffix(hp, "]") {
		host := hp[1 : len(hp)-1]
		if host == "" {
			return "", "", errors.New("empty host")
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() {
			return "", "", fmt.Errorf("invalid bracketed ipv6 host %q", hp)
		}
		return addr.String(), "443", nil
	}
	if !strings.Contains(hp, ":") {
		if strings.ContainsAny(hp, "[]") {
			return "", "", fmt.Errorf("invalid host %q", hp)
		}
		return hp, "443", nil
	}
	host, port, err := net.SplitHostPort(hp)
	if err != nil {
		return "", "", err
	}
	if host == "" {
		return "", "", errors.New("empty host")
	}
	if port == "" || port[0] == '0' {
		return "", "", fmt.Errorf("invalid port %q", port)
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return "", "", fmt.Errorf("invalid port %q", port)
		}
	}
	pNum, err := strconv.Atoi(port)
	if err != nil || pNum < 1 || pNum > 65535 {
		return "", "", fmt.Errorf("invalid port %q", port)
	}
	return host, strconv.Itoa(pNum), nil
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
	return NewControlledProxyWithOptions(vcr, false)
}

// NewControlledProxyWithOptions 创建受控代理客户端，默认禁用环境代理、禁用 3xx 重定向并启用 SSRF 安全拨号器。
func NewControlledProxyWithOptions(vcr *VCRStore, allowPrivate bool) *ControlledProxy {
	if vcr == nil {
		vcr = NewVCRStore()
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy:               nil, // 禁止继承环境 HTTP_PROXY
		DialContext:         netsec.NewSafeDialContext(dialer, allowPrivate),
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     30 * time.Second,
	}
	return &ControlledProxy{
		client: &http.Client{
			Transport: tr,
			Timeout:   defaultProxyHTTPTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		vcr: vcr,
	}
}

// Do 执行受控外部请求；当 replayVCR 为 true 且工具非只读时，直接返回录制的桩响应，杜绝测试污染外部系统。
func (p *ControlledProxy) Do(req *http.Request, allowlist []string, sideEffect v1.SideEffectLevel, replayVCR bool) (*v1.HTTPExchange, error) {
	rawURL := req.URL.String()
	if err := ValidateEgressURL(rawURL, allowlist); err != nil {
		return nil, err
	}

	vcrKey := redactVCRKey(req.Method + " " + rawURL)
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
	ctx          context.Context
	cancel       context.CancelFunc
	exchanges    []v1.HTTPExchange
	blockedError string
	conns        map[net.Conn]struct{}
	closed       bool
}

func (s *proxySession) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *proxySession) context() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

func (s *proxySession) addConn(cs ...net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{}, len(cs))
	}
	for _, c := range cs {
		if c != nil {
			s.conns[c] = struct{}{}
		}
	}
	return true
}

func (s *proxySession) removeConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *proxySession) closeAndSummary() SessionSummary {
	s.mu.Lock()
	s.closed = true
	cancel := s.cancel
	toClose := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		toClose = append(toClose, c)
	}
	s.conns = nil
	out := s.summaryLocked()
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, c := range toClose {
		_ = c.Close()
	}
	return out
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

func (s *proxySession) summaryLocked() SessionSummary {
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

// WithAllowPrivateIPs 控制默认拨号器是否允许访问回环/私网 IP（生产默认 false，仅 dev/测试显式放行）。
func WithAllowPrivateIPs(allow bool) ProxyOption {
	return func(p *TransparentProxy) {
		p.allowPrivateIPs = allow
	}
}

// WithBlockLinkLocal 即使在 allowPrivateIPs=true 时仍强制阻断链路本地/云元数据/未指定地址。
func WithBlockLinkLocal(block bool) ProxyOption {
	return func(p *TransparentProxy) {
		p.blockLinkLocal = block
	}
}

// WithMaxSessions 设置并发会话上限，防止代理会话表无界堆积。
func WithMaxSessions(max int) ProxyOption {
	return func(p *TransparentProxy) {
		if max > 0 {
			p.maxSessions = max
		}
	}
}

// WithTransferLimits 设置单方向 HTTP/CONNECT 传输字节上限与隧道空闲超时。
func WithTransferLimits(maxBytes int64, idleTimeout time.Duration) ProxyOption {
	return func(p *TransparentProxy) {
		if maxBytes > 0 {
			p.maxTransferBytes = maxBytes
		}
		if idleTimeout > 0 {
			p.tunnelIdleTimeout = idleTimeout
		}
	}
}

// WithMaxTunnelDuration 设置 CONNECT 隧道总生命周期超时（防止慢速保活永久占槽）。
func WithMaxTunnelDuration(d time.Duration) ProxyOption {
	return func(p *TransparentProxy) {
		if d > 0 {
			p.maxTunnelDuration = d
		}
	}
}

// TransparentProxy 是独立监听的 HTTP/HTTPS CONNECT 透明出向代理，
// 为沙盒与生产子进程提供按会话隔离的 L2 白名单强阻断、4xx/5xx 抓包与非只读 VCR 录制回放。
type TransparentProxy struct {
	mu                sync.RWMutex
	vcr               *VCRStore
	sessions          map[string]*proxySession
	activeConns       map[net.Conn]struct{}
	dialContext       func(ctx context.Context, network, addr string) (net.Conn, error)
	customDialer      bool
	allowPrivateIPs   bool
	blockLinkLocal    bool
	maxSessions       int
	maxBodyCapture    int
	maxTransferBytes  int64
	tunnelIdleTimeout time.Duration
	maxTunnelDuration time.Duration
	httpClient        *http.Client
	server            *http.Server
	addr              string
	serveDone         chan struct{}
	tunnelWG          sync.WaitGroup
}

// NewTransparentProxy 创建透明出向代理实例（默认开启 SSRF / DNS Rebinding 阻断）。
// 注意：WithDialContext 会绕过默认 netsec 安全拨号器，仅用于离线测试或自带 SSRF 防护的自定义拨号器。
func NewTransparentProxy(vcr *VCRStore, opts ...ProxyOption) *TransparentProxy {
	if vcr == nil {
		vcr = NewVCRStore()
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	p := &TransparentProxy{
		vcr:               vcr,
		sessions:          make(map[string]*proxySession),
		activeConns:       make(map[net.Conn]struct{}),
		maxSessions:       defaultMaxSessions,
		maxBodyCapture:    defaultMaxBodyCapture,
		maxTransferBytes:  defaultMaxTransferBytes,
		tunnelIdleTimeout: defaultTunnelIdleTimeout,
		maxTunnelDuration: defaultMaxTunnelDuration,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	if p.dialContext == nil {
		p.dialContext = netsec.NewSafeDialContextWithLookup(dialer, p.allowPrivateIPs, p.blockLinkLocal, nil)
	} else {
		p.customDialer = true
	}
	tr := &http.Transport{
		Proxy:               nil, // 显式置 nil 防止继承环境 HTTP_PROXY 造成代理自环
		DialContext:         p.dialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     30 * time.Second,
	}
	p.httpClient = &http.Client{
		Transport: tr,
		Timeout:   defaultProxyHTTPTimeout,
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
	if p.maxSessions > 0 && len(p.sessions) >= p.maxSessions {
		p.mu.Unlock()
		return "", "", fmt.Errorf("transparent proxy session limit (%d) reached", p.maxSessions)
	}
	sessCtx, sessCancel := context.WithCancel(context.Background())
	p.sessions[token] = &proxySession{
		id:        token,
		artifact:  artifact,
		replayVCR: replayVCR,
		ctx:       sessCtx,
		cancel:    sessCancel,
	}
	p.mu.Unlock()
	return token, fmt.Sprintf("http://evoreg:%s@%s", token, addr), nil
}

// EndSession 结束会话、原子关闭该会话全部活跃 CONNECT 隧道并回收抓包历史与阻断原因。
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
	return sess.closeAndSummary()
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

	if sess.isClosed() {
		http.Error(w, "proxy session closed", http.StatusProxyAuthRequired)
		return
	}
	if p.maxTransferBytes > 0 && r.ContentLength > p.maxTransferBytes {
		http.Error(w, "request body exceeds egress transfer limit", http.StatusRequestEntityTooLarge)
		return
	}

	reqCtx, reqCancel := mergeCancel(r.Context(), sess.context())
	defer reqCancel()

	var reqBody io.ReadCloser = r.Body
	if r.Body != nil && r.Body != http.NoBody && p.maxTransferBytes > 0 {
		reqBody = http.MaxBytesReader(w, r.Body, p.maxTransferBytes)
	}
	outReq, err := http.NewRequestWithContext(reqCtx, r.Method, rawURL, reqBody)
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
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, "request body exceeds egress transfer limit", http.StatusRequestEntityTooLarge)
			return
		}
		clientMsg := "upstream egress failed"
		if errors.Is(err, netsec.ErrDisallowedAddress) {
			sess.recordBlock(err.Error())
			clientMsg = "target address blocked by egress policy"
		} else {
			clientMsg = "upstream egress failed: " + err.Error()
		}
		sess.addExchange(v1.HTTPExchange{
			RequestMethod:      r.Method,
			RequestURL:         rawURL,
			RequestHeaders:     reqHeaderSnap,
			ResponseStatus:     http.StatusBadGateway,
			ResponseBodySample: err.Error(),
		})
		http.Error(w, clientMsg, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if p.maxTransferBytes > 0 && resp.ContentLength > p.maxTransferBytes {
		http.Error(w, "upstream response exceeds egress transfer limit", http.StatusBadGateway)
		return
	}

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
	transferTruncated := false
	var copyErr error
	if p.maxTransferBytes > 0 {
		// 多读 1 字节以检测未知 Content-Length 的响应是否超出上限，避免把截断体写入 VCR
		n, err := io.Copy(io.MultiWriter(writers...), io.LimitReader(resp.Body, p.maxTransferBytes))
		copyErr = err
		if err == nil && n == p.maxTransferBytes {
			var probe [1]byte
			if pn, _ := resp.Body.Read(probe[:]); pn > 0 {
				transferTruncated = true
			}
		}
	} else {
		_, copyErr = io.Copy(io.MultiWriter(writers...), resp.Body)
	}

	ex := v1.HTTPExchange{
		RequestMethod:      r.Method,
		RequestURL:         rawURL,
		RequestHeaders:     reqHeaderSnap,
		ResponseStatus:     resp.StatusCode,
		ResponseBodySample: sampleBuf.String(),
	}
	sess.addExchange(ex)

	// 仅在会话未关闭、完整读取成功且未超截断上限时录制 VCR 响应，防止残缺/截断体污染回放桩
	if needFullVCR && copyErr == nil && !transferTruncated && vcrCap != nil && !vcrCap.truncated && !sess.isClosed() {
		p.vcr.RecordCassette(vcrKey, sess.artifact.Name, sess.artifact.ContentHash, ex, resp.Header, vcrBuf.Bytes())
	}
}

func mergeCancel(parent, watch context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(watch, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (p *TransparentProxy) handleConnect(w http.ResponseWriter, r *http.Request, sess *proxySession) {
	if sess.isClosed() {
		http.Error(w, "proxy session closed", http.StatusProxyAuthRequired)
		return
	}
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

	dialCtx, dialCancel := mergeCancel(r.Context(), sess.context())
	upstreamConn, err := p.dialContext(dialCtx, "tcp", targetAddr)
	dialCancel()
	if err != nil {
		clientMsg := "connect upstream failed"
		if errors.Is(err, netsec.ErrDisallowedAddress) {
			sess.recordBlock(err.Error())
			clientMsg = "target address blocked by egress policy"
		} else {
			clientMsg = "connect upstream failed: " + err.Error()
		}
		sess.addExchange(v1.HTTPExchange{
			RequestMethod:      http.MethodConnect,
			RequestURL:         "https://" + targetAddr,
			ResponseStatus:     http.StatusBadGateway,
			ResponseBodySample: err.Error(),
		})
		http.Error(w, clientMsg, http.StatusBadGateway)
		return
	}
	if sess.isClosed() {
		_ = upstreamConn.Close()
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

	if !sess.addConn(clientConn, upstreamConn) {
		_ = upstreamConn.Close()
		_ = clientConn.Close()
		return
	}
	if !p.trackConnsAndTunnel(clientConn, upstreamConn) {
		sess.removeConn(clientConn)
		sess.removeConn(upstreamConn)
		_ = upstreamConn.Close()
		_ = clientConn.Close()
		return
	}

	_ = clientConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		p.tunnelWG.Done()
		sess.removeConn(clientConn)
		sess.removeConn(upstreamConn)
		p.untrackConn(clientConn)
		p.untrackConn(upstreamConn)
		_ = upstreamConn.Close()
		_ = clientConn.Close()
		return
	}

	sess.addExchange(v1.HTTPExchange{
		RequestMethod:  http.MethodConnect,
		RequestURL:     "https://" + targetAddr,
		ResponseStatus: http.StatusOK,
	})

	idleTimeout := p.tunnelIdleTimeout
	maxBytes := p.maxTransferBytes
	var totalDeadline time.Time
	if p.maxTunnelDuration > 0 {
		totalDeadline = time.Now().Add(p.maxTunnelDuration)
	}

	go func() {
		defer p.tunnelWG.Done()
		defer sess.removeConn(clientConn)
		defer sess.removeConn(upstreamConn)
		defer p.untrackConn(clientConn)
		defer p.untrackConn(upstreamConn)
		defer upstreamConn.Close()
		defer clientConn.Close()

		var wg sync.WaitGroup
		wg.Add(2)

		// 客户端 -> 上游（先排空 Hijack 前可能已缓冲的字节）
		go func() {
			defer wg.Done()
			var sent int64
			if bufRW != nil && bufRW.Reader.Buffered() > 0 {
				buffered := make([]byte, bufRW.Reader.Buffered())
				n, readErr := io.ReadFull(bufRW.Reader, buffered)
				if n > 0 {
					if maxBytes > 0 && int64(n) > maxBytes {
						_ = upstreamConn.Close()
						_ = clientConn.Close()
						return
					}
					setConnDeadline(upstreamConn, idleTimeout, totalDeadline, true)
					if _, writeErr := upstreamConn.Write(buffered[:n]); writeErr != nil {
						closeWrite(upstreamConn)
						return
					}
					sent += int64(n)
				}
				if readErr != nil {
					closeWrite(upstreamConn)
					return
				}
			}
			if maxBytes > 0 && sent >= maxBytes {
				_ = upstreamConn.Close()
				_ = clientConn.Close()
				return
			}
			remaining := int64(-1)
			if maxBytes > 0 {
				remaining = maxBytes - sent
			}
			if copyWithIdleAndLimit(upstreamConn, clientConn, idleTimeout, totalDeadline, remaining) {
				_ = upstreamConn.Close()
				_ = clientConn.Close()
				return
			}
			closeWrite(upstreamConn)
		}()

		// 上游 -> 客户端
		go func() {
			defer wg.Done()
			limit := int64(-1)
			if maxBytes > 0 {
				limit = maxBytes
			}
			if copyWithIdleAndLimit(clientConn, upstreamConn, idleTimeout, totalDeadline, limit) {
				_ = upstreamConn.Close()
				_ = clientConn.Close()
				return
			}
			closeWrite(clientConn)
		}()

		wg.Wait()
	}()
}

func setConnDeadline(c net.Conn, idleTimeout time.Duration, totalDeadline time.Time, write bool) {
	var dl time.Time
	if idleTimeout > 0 {
		dl = time.Now().Add(idleTimeout)
	}
	if !totalDeadline.IsZero() && (dl.IsZero() || totalDeadline.Before(dl)) {
		dl = totalDeadline
	}
	if dl.IsZero() {
		return
	}
	if write {
		_ = c.SetWriteDeadline(dl)
	} else {
		_ = c.SetReadDeadline(dl)
	}
}

// copyWithIdleAndLimit 返回 true 表示命中字节配额或超时需要双端强关以防 tarpit 挂死。
func copyWithIdleAndLimit(dst, src net.Conn, idleTimeout time.Duration, totalDeadline time.Time, maxBytes int64) bool {
	if maxBytes == 0 {
		return true
	}
	buf := make([]byte, 32*1024)
	var total int64
	for {
		setConnDeadline(src, idleTimeout, totalDeadline, false)
		nr, rErr := src.Read(buf)
		if nr > 0 {
			if maxBytes > 0 && total+int64(nr) > maxBytes {
				return true
			}
			setConnDeadline(dst, idleTimeout, totalDeadline, true)
			nw, wErr := dst.Write(buf[:nr])
			total += int64(nw)
			if wErr != nil || nw != nr {
				return false
			}
		}
		if rErr != nil {
			var ne net.Error
			if errors.As(rErr, &ne) && ne.Timeout() {
				return true
			}
			return false
		}
	}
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
	"Trailer":             true,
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
