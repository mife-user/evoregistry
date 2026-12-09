package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

const (
	maxWebhookBodyBytes  = 1 << 20 // 1 MiB
	defaultDedupWindow   = 5 * time.Minute
	maxSeenDedupEntries  = 10000
	defaultWebhookExpiry = 5 * time.Second
)

// WebhookEndpoint 描述一个远端 HTTP Webhook 事件订阅目标。
type WebhookEndpoint struct {
	URL        string        `json:"url"`
	EventTypes []string      `json:"event_types,omitempty"` // 空或含 "*" 表示订阅全部事件
	Secret     string        `json:"-"`
	Timeout    time.Duration `json:"timeout,omitempty"`
	MaxRetries int           `json:"max_retries,omitempty"`
}

// WebhookConfig 配置基于 HTTP CloudEvents Webhook 的分布式事件总线。
type WebhookConfig struct {
	NodeID               string
	Endpoints            []WebhookEndpoint
	SigningSecret        string
	DisableLocalDispatch bool
	BlockPrivateIPs      bool
	BlockLinkLocal       bool
	MaxKeep              int
	DedupWindow          time.Duration
	HTTPClient           *http.Client
}

// WebhookBus 实现跨进程 HTTP Webhook 事件广播与入站验签去重派发。
type WebhookBus struct {
	nodeID        string
	signingSecret string
	localDispatch bool
	maxKeep       int
	dedupWindow   time.Duration
	client        *http.Client

	mu        sync.RWMutex
	handlers  map[string][]HandlerFunc
	endpoints []WebhookEndpoint
	recent    []cloudevents.Event
	seen      map[string]time.Time
	closed    bool
}

// NewWebhookBus 创建 HTTP Webhook 分布式事件总线实例。
func NewWebhookBus(cfg WebhookConfig) (*WebhookBus, error) {
	nodeID := strings.TrimSpace(cfg.NodeID)
	if nodeID == "" {
		nodeID = newNodeID()
	}
	maxKeep := cfg.MaxKeep
	if maxKeep <= 0 {
		maxKeep = 200
	}
	dedup := cfg.DedupWindow
	if dedup <= 0 {
		dedup = defaultDedupWindow
	}
	client := cfg.HTTPClient
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if cfg.BlockPrivateIPs || cfg.BlockLinkLocal {
			dialer := &net.Dialer{Timeout: defaultWebhookExpiry}
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil {
					return nil, err
				}
				for _, ip := range ips {
					if cfg.BlockPrivateIPs && isBlockedWebhookIP(ip.IP) {
						return nil, fmt.Errorf("ssrf guard blocked private/link-local ip %s", ip.IP.String())
					}
					if cfg.BlockLinkLocal && (ip.IP.IsLinkLocalUnicast() || ip.IP.IsLinkLocalMulticast() || ip.IP.IsUnspecified()) {
						return nil, fmt.Errorf("ssrf guard blocked link-local ip %s", ip.IP.String())
					}
				}
				if len(ips) == 0 {
					return nil, fmt.Errorf("no addresses resolved for %q", host)
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
			}
		}
		client = &http.Client{
			Timeout:   defaultWebhookExpiry,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	validEps := make([]WebhookEndpoint, 0, len(cfg.Endpoints))
	for _, ep := range cfg.Endpoints {
		if err := validateWebhookURL(ep.URL); err != nil {
			return nil, err
		}
		if ep.Timeout <= 0 {
			ep.Timeout = defaultWebhookExpiry
		}
		if ep.MaxRetries <= 0 {
			ep.MaxRetries = 2
		}
		validEps = append(validEps, ep)
	}

	return &WebhookBus{
		nodeID:        nodeID,
		signingSecret: cfg.SigningSecret,
		localDispatch: !cfg.DisableLocalDispatch,
		maxKeep:       maxKeep,
		dedupWindow:   dedup,
		client:        client,
		handlers:      make(map[string][]HandlerFunc),
		endpoints:     validEps,
		seen:          make(map[string]time.Time),
	}, nil
}

func validateWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid webhook endpoint url %q", raw)
	}
	return nil
}

// NodeID 返回当前总线节点唯一标识（用于防回环）。
func (b *WebhookBus) NodeID() string { return b.nodeID }

// AddEndpoint 动态注册或更新远端 Webhook 订阅端（按 URL 去重更新）。
func (b *WebhookBus) AddEndpoint(ep WebhookEndpoint) error {
	if err := validateWebhookURL(ep.URL); err != nil {
		return err
	}
	if ep.Timeout <= 0 {
		ep.Timeout = defaultWebhookExpiry
	}
	if ep.MaxRetries <= 0 {
		ep.MaxRetries = 2
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.endpoints {
		if b.endpoints[i].URL == ep.URL {
			b.endpoints[i] = ep
			return nil
		}
	}
	b.endpoints = append(b.endpoints, ep)
	return nil
}

// RemoveEndpoint 注销指定 URL 的远端 Webhook 订阅端。
func (b *WebhookBus) RemoveEndpoint(targetURL string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.endpoints[:0]
	for _, ep := range b.endpoints {
		if ep.URL != targetURL {
			out = append(out, ep)
		}
	}
	b.endpoints = out
}

// ListEndpoints 返回当前已注册的远端 Webhook 列表快照。
func (b *WebhookBus) ListEndpoints() []WebhookEndpoint {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]WebhookEndpoint, len(b.endpoints))
	for i, ep := range b.endpoints {
		cp := ep
		cp.EventTypes = append([]string(nil), ep.EventTypes...)
		out[i] = cp
	}
	return out
}

// Subscribe 注册本地事件处理器。
func (b *WebhookBus) Subscribe(eventType string, handler HandlerFunc) {
	if handler == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers[eventType] = append(b.handlers[eventType], handler)
}

// Publish 派发事件到本地订阅者并推送至所有匹配的远端 Webhook 端点。
func (b *WebhookBus) Publish(ctx context.Context, evt cloudevents.Event) error {
	if ctx == nil {
		ctx = context.Background()
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errors.New("webhook bus closed")
	}
	b.appendRecentLocked(evt)
	if evt.ID != "" {
		b.markSeenLocked(evt.ID, time.Now().UTC())
	}
	var matched []HandlerFunc
	if b.localDispatch {
		matched = append(matched, b.handlers[evt.Type]...)
		matched = append(matched, b.handlers["*"]...)
	}
	eps := make([]WebhookEndpoint, 0, len(b.endpoints))
	for _, ep := range b.endpoints {
		if endpointMatches(ep, evt.Type) {
			eps = append(eps, ep)
		}
	}
	b.mu.Unlock()

	var errs []error
	for _, h := range matched {
		if err := h(ctx, evt); err != nil {
			errs = append(errs, err)
		}
	}

	if len(eps) > 0 {
		body, err := json.Marshal(evt)
		if err != nil {
			return err
		}
		var wg sync.WaitGroup
		var errMu sync.Mutex
		for _, ep := range eps {
			wg.Add(1)
			go func(endpoint WebhookEndpoint) {
				defer wg.Done()
				if err := b.deliverWithRetry(ctx, endpoint, evt, body); err != nil {
					errMu.Lock()
					errs = append(errs, err)
					errMu.Unlock()
				}
			}(ep)
		}
		wg.Wait()
	}
	return errors.Join(errs...)
}

func endpointMatches(ep WebhookEndpoint, eventType string) bool {
	if len(ep.EventTypes) == 0 || slices.Contains(ep.EventTypes, "*") {
		return true
	}
	return slices.Contains(ep.EventTypes, eventType)
}

func (b *WebhookBus) deliverWithRetry(ctx context.Context, ep WebhookEndpoint, evt cloudevents.Event, body []byte) error {
	secret := ep.Secret
	if secret == "" {
		secret = b.signingSecret
	}
	var lastErr error
	attempts := ep.MaxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		reqCtx, cancel := context.WithTimeout(ctx, ep.Timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, ep.URL, bytes.NewReader(body))
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("Content-Type", "application/cloudevents+json")
		req.Header.Set("Ce-Specversion", sanitizeHeaderValue(evt.SpecVersion))
		req.Header.Set("Ce-Id", sanitizeHeaderValue(evt.ID))
		req.Header.Set("Ce-Type", sanitizeHeaderValue(evt.Type))
		req.Header.Set("Ce-Source", sanitizeHeaderValue(evt.Source))
		if evt.Subject != "" {
			req.Header.Set("Ce-Subject", sanitizeHeaderValue(evt.Subject))
		}
		req.Header.Set("X-EvoRegistry-Origin", sanitizeHeaderValue(b.nodeID))
		if secret != "" {
			req.Header.Set("X-EvoRegistry-Signature-256", "sha256="+computeHMACSHA256Hex(secret, body))
		}

		resp, err := b.client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			cancel()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			lastErr = fmt.Errorf("webhook %s returned HTTP %d", ep.URL, resp.StatusCode)
			if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				return lastErr
			}
		} else {
			cancel()
			lastErr = fmt.Errorf("webhook %s request failed: %w", ep.URL, err)
		}

		if attempt+1 < attempts {
			backoff := time.Duration(40*(1<<attempt)) * time.Millisecond
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
		}
	}
	return lastErr
}

// ServeHTTP 处理远端节点推送的入站 CloudEvents（挂载于 POST /v1/events/ingest）。
func (b *WebhookBus) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeHTTPJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	bodyReader := http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes)
	body, err := io.ReadAll(bodyReader)
	if err != nil {
		writeHTTPJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
		return
	}

	if b.signingSecret != "" {
		sigHeader := strings.TrimSpace(r.Header.Get("X-EvoRegistry-Signature-256"))
		const prefix = "sha256="
		if !strings.HasPrefix(strings.ToLower(sigHeader), prefix) {
			writeHTTPJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing webhook signature"})
			return
		}
		gotHex := strings.TrimSpace(sigHeader[len(prefix):])
		gotBytes, err := hex.DecodeString(gotHex)
		if err != nil {
			writeHTTPJSON(w, http.StatusForbidden, map[string]any{"error": "malformed webhook signature"})
			return
		}
		expected := computeHMACSHA256Bytes(b.signingSecret, body)
		if !hmac.Equal(gotBytes, expected) {
			writeHTTPJSON(w, http.StatusForbidden, map[string]any{"error": "invalid webhook signature"})
			return
		}
	}

	if origin := strings.TrimSpace(r.Header.Get("X-EvoRegistry-Origin")); origin != "" && origin == b.nodeID {
		writeHTTPJSON(w, http.StatusOK, map[string]any{"status": "ignored_self_origin"})
		return
	}

	var evt cloudevents.Event
	if err := json.Unmarshal(body, &evt); err != nil {
		writeHTTPJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if strings.TrimSpace(evt.ID) == "" || strings.TrimSpace(evt.Type) == "" {
		writeHTTPJSON(w, http.StatusBadRequest, map[string]any{"error": "event id and type are required"})
		return
	}

	now := time.Now().UTC()
	b.mu.Lock()
	if b.isSeenLocked(evt.ID, now) {
		b.mu.Unlock()
		writeHTTPJSON(w, http.StatusOK, map[string]any{"status": "duplicate"})
		return
	}
	b.markSeenLocked(evt.ID, now)
	b.appendRecentLocked(evt)
	matched := make([]HandlerFunc, 0, len(b.handlers[evt.Type])+len(b.handlers["*"]))
	matched = append(matched, b.handlers[evt.Type]...)
	matched = append(matched, b.handlers["*"]...)
	b.mu.Unlock()

	for _, h := range matched {
		if err := h(r.Context(), evt); err != nil {
			// 回滚去重标记，允许远端重试恢复
			b.mu.Lock()
			delete(b.seen, evt.ID)
			b.mu.Unlock()
			writeHTTPJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
	}
	writeHTTPJSON(w, http.StatusAccepted, map[string]any{"status": "accepted", "id": evt.ID})
}

func (b *WebhookBus) appendRecentLocked(evt cloudevents.Event) {
	if evt.ID != "" && len(b.recent) > 0 && b.recent[len(b.recent)-1].ID == evt.ID {
		return
	}
	b.recent = append(b.recent, evt)
	if len(b.recent) > b.maxKeep {
		b.recent = b.recent[len(b.recent)-b.maxKeep:]
	}
}

func (b *WebhookBus) isSeenLocked(eventID string, now time.Time) bool {
	exp, ok := b.seen[eventID]
	if !ok {
		return false
	}
	if !exp.After(now) {
		delete(b.seen, eventID)
		return false
	}
	return true
}

func (b *WebhookBus) markSeenLocked(eventID string, now time.Time) {
	if len(b.seen) >= maxSeenDedupEntries {
		for k, exp := range b.seen {
			if !exp.After(now) {
				delete(b.seen, k)
			}
		}
		if len(b.seen) >= maxSeenDedupEntries {
			for k := range b.seen {
				delete(b.seen, k)
				if len(b.seen) < maxSeenDedupEntries/2 {
					break
				}
			}
		}
	}
	b.seen[eventID] = now.Add(b.dedupWindow)
}

// RecentEvents 按时间倒序返回最近事件列表。
func (b *WebhookBus) RecentEvents(limit int) []cloudevents.Event {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if limit <= 0 || limit > len(b.recent) {
		limit = len(b.recent)
	}
	out := make([]cloudevents.Event, limit)
	for i := 0; i < limit; i++ {
		out[i] = b.recent[len(b.recent)-1-i]
	}
	return out
}

// Close 标记总线关闭。
func (b *WebhookBus) Close() error {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	return nil
}

func computeHMACSHA256Bytes(secret string, data []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(data)
	return mac.Sum(nil)
}

func computeHMACSHA256Hex(secret string, data []byte) string {
	return hex.EncodeToString(computeHMACSHA256Bytes(secret, data))
}

func newNodeID() string {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("node-%d", time.Now().UnixNano())
	}
	return "node-" + hex.EncodeToString(raw[:])
}

func isBlockedWebhookIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

func writeHTTPJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
