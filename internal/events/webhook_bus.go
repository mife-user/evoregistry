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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/evoregistry/evoregistry/internal/netsec"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

const (
	HeaderWebhookTimestamp  = "X-EvoRegistry-Timestamp"
	maxWebhookBodyBytes     = 1 << 20 // 1 MiB
	defaultDedupWindow      = 5 * time.Minute
	defaultMaxTimestampSkew = 5 * time.Minute
	defaultMaxEndpoints     = 64
	maxRetryBackoffShift    = 8
	maxEndpointRetries      = 10
	maxSeenDedupEntries     = 10000
	defaultWebhookExpiry    = 5 * time.Second
)

// WebhookEndpoint 描述一个远端 HTTP Webhook 事件订阅目标。
type WebhookEndpoint struct {
	URL        string        `json:"url"`
	EventTypes []string      `json:"event_types,omitempty"` // 空或含 "*" 表示订阅全部事件
	Secret     string        `json:"-"`
	Timeout    time.Duration `json:"timeout,omitempty"`
	MaxRetries int           `json:"max_retries,omitempty"`
	ExpiresAt  time.Time     `json:"expires_at,omitempty"`
}

// WebhookConfig 配置基于 HTTP CloudEvents Webhook 的分布式事件总线。
type WebhookConfig struct {
	NodeID               string
	Endpoints            []WebhookEndpoint
	SigningSecret        string
	RequireSecret        bool
	MaxTimestampSkew     time.Duration
	MaxEndpoints         int
	DisableLocalDispatch bool
	BlockPrivateIPs      bool
	BlockLinkLocal       bool
	MaxKeep              int
	DedupWindow          time.Duration
	HTTPClient           *http.Client
}

// WebhookBus 实现跨进程 HTTP Webhook 事件广播与入站验签去重派发。
type WebhookBus struct {
	nodeID           string
	signingSecret    string
	requireSecret    bool
	maxTimestampSkew time.Duration
	maxEndpoints     int
	blockPrivateIPs  bool
	blockLinkLocal   bool
	localDispatch    bool
	maxKeep          int
	dedupWindow      time.Duration
	client           *http.Client

	mu        sync.RWMutex
	handlers  map[string][]HandlerFunc
	endpoints []WebhookEndpoint
	recent    []cloudevents.Event
	seen      map[string]time.Time
	closed    bool
}

// NewWebhookBus 创建 HTTP Webhook 分布式事件总线实例。
func NewWebhookBus(cfg WebhookConfig) (*WebhookBus, error) {
	signingSecret := strings.TrimSpace(cfg.SigningSecret)
	if cfg.RequireSecret && signingSecret == "" {
		return nil, errors.New("webhook bus signing secret is required (fail-closed)")
	}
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
	maxSkew := cfg.MaxTimestampSkew
	if maxSkew <= 0 {
		maxSkew = defaultMaxTimestampSkew
	}
	if dedup < maxSkew+10*time.Second {
		dedup = maxSkew + 10*time.Second
	}
	maxEndpoints := cfg.MaxEndpoints
	if maxEndpoints <= 0 {
		maxEndpoints = defaultMaxEndpoints
	}
	var client *http.Client
	if cfg.HTTPClient == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if cfg.BlockPrivateIPs || cfg.BlockLinkLocal {
			tr.Proxy = nil // 严禁通过环境 HTTP_PROXY/HTTPS_PROXY 绕过 SSRF 拨号守卫
			dialer := &net.Dialer{Timeout: defaultWebhookExpiry}
			tr.DialContext = netsec.NewSafeDialContextWithLookup(dialer, !cfg.BlockPrivateIPs, cfg.BlockLinkLocal, nil)
		}
		client = &http.Client{
			Timeout:   defaultWebhookExpiry,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		cp := *cfg.HTTPClient
		cp.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		if cfg.BlockPrivateIPs || cfg.BlockLinkLocal {
			if cp.Transport == nil {
				tr := http.DefaultTransport.(*http.Transport).Clone()
				tr.Proxy = nil
				dialer := &net.Dialer{Timeout: defaultWebhookExpiry}
				tr.DialContext = netsec.NewSafeDialContextWithLookup(dialer, !cfg.BlockPrivateIPs, cfg.BlockLinkLocal, nil)
				cp.Transport = tr
			} else if tr, ok := cp.Transport.(*http.Transport); ok {
				trClone := tr.Clone()
				trClone.Proxy = nil
				dialer := &net.Dialer{Timeout: defaultWebhookExpiry}
				trClone.DialContext = netsec.NewSafeDialContextWithLookup(dialer, !cfg.BlockPrivateIPs, cfg.BlockLinkLocal, nil)
				cp.Transport = trClone
			}
		}
		client = &cp
	}

	validEps := make([]WebhookEndpoint, 0, len(cfg.Endpoints))
	for _, ep := range cfg.Endpoints {
		ep.URL = strings.TrimSpace(ep.URL)
		if _, err := validateWebhookEndpointURL(ep.URL, cfg.BlockPrivateIPs, cfg.BlockLinkLocal); err != nil {
			return nil, err
		}
		if ep.Timeout <= 0 {
			ep.Timeout = defaultWebhookExpiry
		} else if ep.Timeout > 60*time.Second {
			ep.Timeout = 60 * time.Second
		}
		if ep.MaxRetries < 0 {
			ep.MaxRetries = 0
		} else if ep.MaxRetries == 0 {
			ep.MaxRetries = 2
		} else if ep.MaxRetries > maxEndpointRetries {
			ep.MaxRetries = maxEndpointRetries
		}
		validEps = append(validEps, ep)
	}
	if len(validEps) > maxEndpoints {
		return nil, fmt.Errorf("too many webhook endpoints: %d exceeds max %d", len(validEps), maxEndpoints)
	}

	return &WebhookBus{
		nodeID:           nodeID,
		signingSecret:    signingSecret,
		requireSecret:    cfg.RequireSecret,
		maxTimestampSkew: maxSkew,
		maxEndpoints:     maxEndpoints,
		blockPrivateIPs:  cfg.BlockPrivateIPs,
		blockLinkLocal:   cfg.BlockLinkLocal,
		localDispatch:    !cfg.DisableLocalDispatch,
		maxKeep:          maxKeep,
		dedupWindow:      dedup,
		client:           client,
		handlers:         make(map[string][]HandlerFunc),
		endpoints:        validEps,
		seen:             make(map[string]time.Time),
	}, nil
}

func validateWebhookEndpointURL(raw string, blockPrivate, blockLinkLocal bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("invalid webhook endpoint url %q", raw)
	}
	if blockPrivate || blockLinkLocal {
		if err := netsec.ValidateHostWithOptions(u.Hostname(), !blockPrivate, blockLinkLocal); err != nil {
			return nil, fmt.Errorf("webhook endpoint blocked by ssrf guard: %w", err)
		}
	}
	return u, nil
}

// NodeID 返回当前总线节点唯一标识（用于防回环）。
func (b *WebhookBus) NodeID() string { return b.nodeID }

// AddEndpoint 动态注册或更新远端 Webhook 订阅端（按 URL 去重更新）。
func (b *WebhookBus) AddEndpoint(ep WebhookEndpoint) error {
	ep.URL = strings.TrimSpace(ep.URL)
	if _, err := validateWebhookEndpointURL(ep.URL, b.blockPrivateIPs, b.blockLinkLocal); err != nil {
		return err
	}
	if ep.Timeout <= 0 {
		ep.Timeout = defaultWebhookExpiry
	} else if ep.Timeout > 60*time.Second {
		ep.Timeout = 60 * time.Second
	}
	if ep.MaxRetries < 0 {
		ep.MaxRetries = 0
	} else if ep.MaxRetries == 0 {
		ep.MaxRetries = 2
	} else if ep.MaxRetries > maxEndpointRetries {
		ep.MaxRetries = maxEndpointRetries
	}
	now := time.Now().UTC()
	if !ep.ExpiresAt.IsZero() && !ep.ExpiresAt.After(now) {
		return errors.New("webhook endpoint is already expired")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneExpiredEndpointsLocked(now)
	for i := range b.endpoints {
		if b.endpoints[i].URL == ep.URL {
			b.endpoints[i] = ep
			return nil
		}
	}
	if b.maxEndpoints > 0 && len(b.endpoints) >= b.maxEndpoints {
		return fmt.Errorf("webhook endpoint limit reached (%d)", b.maxEndpoints)
	}
	b.endpoints = append(b.endpoints, ep)
	return nil
}

func (b *WebhookBus) pruneExpiredEndpointsLocked(now time.Time) {
	if len(b.endpoints) == 0 {
		return
	}
	out := b.endpoints[:0]
	for _, ep := range b.endpoints {
		if !ep.ExpiresAt.IsZero() && !ep.ExpiresAt.After(now) {
			continue
		}
		out = append(out, ep)
	}
	clear(b.endpoints[len(out):])
	b.endpoints = out
}

// RemoveEndpoint 注销指定 URL 的远端 Webhook 订阅端。
func (b *WebhookBus) RemoveEndpoint(targetURL string) {
	targetURL = strings.TrimSpace(targetURL)
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.endpoints[:0]
	for _, ep := range b.endpoints {
		if ep.URL != targetURL {
			out = append(out, ep)
		}
	}
	clear(b.endpoints[len(out):])
	b.endpoints = out
}

// ListEndpoints 返回当前已注册的远端 Webhook 列表快照（脱敏 Secret）。
func (b *WebhookBus) ListEndpoints() []WebhookEndpoint {
	now := time.Now().UTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneExpiredEndpointsLocked(now)
	out := make([]WebhookEndpoint, len(b.endpoints))
	for i, ep := range b.endpoints {
		cp := ep
		cp.Secret = ""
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
	now := time.Now().UTC()
	b.pruneExpiredEndpointsLocked(now)
	b.appendRecentLocked(evt)
	if evt.ID != "" {
		b.markSeenLocked(evt.ID, now)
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
	secret := strings.TrimSpace(ep.Secret)
	if secret == "" {
		secret = b.signingSecret
	}
	if b.requireSecret && secret == "" {
		return errors.New("webhook delivery signing secret is empty (fail-closed)")
	}
	var lastErr error
	retries := ep.MaxRetries
	if retries < 0 {
		retries = 0
	} else if retries > maxEndpointRetries {
		retries = maxEndpointRetries
	}
	attempts := retries + 1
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
			ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
			req.Header.Set(HeaderWebhookTimestamp, ts)
			req.Header.Set("X-EvoRegistry-Signature-256", "sha256="+computeTimestampedHMACSHA256Hex(secret, ts, body))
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
			if errors.Is(err, netsec.ErrDisallowedAddress) {
				return lastErr
			}
		}

		if attempt+1 < attempts {
			shift := attempt
			if shift > maxRetryBackoffShift {
				shift = maxRetryBackoffShift
			}
			backoff := time.Duration(40*(1<<shift)) * time.Millisecond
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

	now := time.Now().UTC()
	if b.requireSecret && b.signingSecret == "" {
		writeHTTPJSON(w, http.StatusUnauthorized, map[string]any{"error": "webhook signing secret is not configured (fail-closed)"})
		return
	}
	if b.signingSecret != "" {
		tsHeader := strings.TrimSpace(r.Header.Get(HeaderWebhookTimestamp))
		if tsHeader == "" {
			writeHTTPJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing webhook timestamp"})
			return
		}
		tsSec, err := strconv.ParseInt(tsHeader, 10, 64)
		if err != nil || strconv.FormatInt(tsSec, 10) != tsHeader {
			writeHTTPJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid webhook timestamp"})
			return
		}
		maxSkew := b.maxTimestampSkew
		if maxSkew <= 0 {
			maxSkew = defaultMaxTimestampSkew
		}
		skewSec := absInt64Diff(now.Unix(), tsSec)
		maxSkewSec := uint64(maxSkew / time.Second)
		if skewSec > maxSkewSec+1 {
			writeHTTPJSON(w, http.StatusUnauthorized, map[string]any{"error": "webhook timestamp skew exceeds limit"})
			return
		}
		diff := now.Sub(time.Unix(tsSec, 0))
		if diff < 0 {
			diff = -diff
		}
		if diff > maxSkew {
			writeHTTPJSON(w, http.StatusUnauthorized, map[string]any{"error": "webhook timestamp skew exceeds limit"})
			return
		}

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
		expected := computeTimestampedHMACSHA256Bytes(b.signingSecret, tsHeader, body)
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
			// 按过期时间升序驱逐最早过期的一半，避免 Go map 随机驱逐活跃去重键
			type entry struct {
				id  string
				exp time.Time
			}
			items := make([]entry, 0, len(b.seen))
			for k, exp := range b.seen {
				items = append(items, entry{id: k, exp: exp})
			}
			sort.Slice(items, func(i, j int) bool {
				if !items[i].exp.Equal(items[j].exp) {
					return items[i].exp.Before(items[j].exp)
				}
				return items[i].id < items[j].id
			})
			evictCount := len(items) - maxSeenDedupEntries/2 + 1
			if evictCount > len(items) {
				evictCount = len(items)
			}
			for i := 0; i < evictCount; i++ {
				delete(b.seen, items[i].id)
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

func computeTimestampedHMACSHA256Bytes(secret, timestamp string, data []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(data)
	return mac.Sum(nil)
}

func computeTimestampedHMACSHA256Hex(secret, timestamp string, data []byte) string {
	return hex.EncodeToString(computeTimestampedHMACSHA256Bytes(secret, timestamp, data))
}

func absInt64Diff(a, b int64) uint64 {
	if a >= b {
		return uint64(a) - uint64(b)
	}
	return uint64(b) - uint64(a)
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
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("node-%d", time.Now().UnixNano())
	}
	return "node-" + hex.EncodeToString(raw[:])
}

func writeHTTPJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
