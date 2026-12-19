package policy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/evoregistry/evoregistry/internal/netsec"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

const (
	defaultDispatchTimeout = 5 * time.Second
	maxDispatchRetries     = 3
	maxResponseReadBytes   = 4096
)

var reservedOutboundHeaders = map[string]bool{
	"host":                       true,
	"content-length":             true,
	"content-type":               true,
	"transfer-encoding":          true,
	"connection":                 true,
	"proxy-authorization":        true,
	"expect":                     true,
	"x-evoregistry-signature":    true,
	"x-evoregistry-timestamp":    true,
	"x-evoregistry-delivery-id":  true,
	"x-evoregistry-event-id":     true,
	"x-evoregistry-event-type":   true,
	"x-evoregistry-callback-url": true,
}

func newDeliveryID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("dlv-%d", time.Now().UnixNano())
	}
	return "dlv-" + hex.EncodeToString(b[:])
}

func validateWebhookURL(rawURL string, allowPrivate bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid webhook URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported webhook URL scheme %q (expected http or https)", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("webhook URL must not embed credentials")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("webhook URL missing host")
	}
	if err := netsec.ValidateHostWithOptions(host, allowPrivate, true); err != nil {
		return nil, fmt.Errorf("webhook target blocked by SSRF guard: %w", err)
	}
	return u, nil
}

func newPolicyTransport(allowPrivate bool) *http.Transport {
	dialer := &net.Dialer{Timeout: defaultDispatchTimeout}
	return &http.Transport{
		Proxy:               nil,
		DialContext:         netsec.NewSafeDialContextWithLookup(dialer, allowPrivate, true, nil),
		TLSHandshakeTimeout: defaultDispatchTimeout,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     30 * time.Second,
	}
}

func buildPolicyHTTPClient(cfg DeliveryConfig, sharedTransport *http.Transport, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultDispatchTimeout
	}
	if cfg.HTTPClient != nil {
		cp := *cfg.HTTPClient
		cp.Timeout = timeout
		cp.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
		return &cp
	}
	tr := sharedTransport
	if tr == nil {
		tr = newPolicyTransport(cfg.AllowPrivateIPs)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func dispatchWebhook(ctx context.Context, cfg DeliveryConfig, rule Rule, evt cloudevents.Event, deliveryID, callbackURL, secret string) (statusCode int, err error) {
	return dispatchWebhookWithTransport(ctx, cfg, nil, rule, evt, deliveryID, callbackURL, secret)
}

func dispatchWebhookWithTransport(ctx context.Context, cfg DeliveryConfig, sharedTransport *http.Transport, rule Rule, evt cloudevents.Event, deliveryID, callbackURL, secret string) (statusCode int, err error) {
	if strings.TrimSpace(secret) == "" {
		return 0, errors.New("webhook signing secret is empty (fail-closed)")
	}
	if _, err := validateWebhookURL(rule.WebhookURL, cfg.AllowPrivateIPs); err != nil {
		return 0, err
	}

	body, contentType, extraHeaders, err := FormatPluginPayload(rule, evt, deliveryID, callbackURL)
	if err != nil {
		return 0, fmt.Errorf("format plugin payload: %w", err)
	}
	if contentType == "" {
		contentType = "application/json"
	}

	const maxPolicyTimeoutMS = 60000
	timeout := defaultDispatchTimeout
	if rule.TimeoutMS > 0 {
		ms := rule.TimeoutMS
		if ms > maxPolicyTimeoutMS {
			ms = maxPolicyTimeoutMS
		}
		timeout = time.Duration(ms) * time.Millisecond
	}
	client := buildPolicyHTTPClient(cfg, sharedTransport, timeout)

	retries := rule.MaxRetries
	if retries < 0 {
		retries = 0
	}
	if retries > maxDispatchRetries {
		retries = maxDispatchRetries
	}

	var lastErr error
	var lastStatus int
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(attempt*100) * time.Millisecond
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return lastStatus, ctx.Err()
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, rule.WebhookURL, bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", contentType)

		// 先注入用户自定义头（严格拦截 CRLF 与保留安全头）
		for k, v := range extraHeaders {
			setSafeHeader(req.Header, k, v)
		}
		for k, v := range rule.Headers {
			setSafeHeader(req.Header, k, v)
		}

		// 最后写入标准 EvoRegistry 审计与 HMAC 签名头（防止被覆盖）
		req.Header.Set(HeaderDeliveryID, deliveryID)
		req.Header.Set(HeaderEventID, evt.ID)
		req.Header.Set(HeaderEventType, evt.Type)
		if callbackURL != "" {
			req.Header.Set(HeaderCallbackURL, callbackURL)
		}
		if strings.TrimSpace(secret) != "" {
			ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
			req.Header.Set(HeaderTimestamp, ts)
			req.Header.Set(HeaderSignature, SignPayload(secret, ts, body))
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if errors.Is(err, netsec.ErrDisallowedAddress) {
				return 0, lastErr
			}
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseReadBytes))
		_ = resp.Body.Close()
		lastStatus = resp.StatusCode

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp.StatusCode, nil
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return resp.StatusCode, fmt.Errorf("webhook returned redirect HTTP %d (redirects blocked)", resp.StatusCode)
		}
		lastErr = fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
		if resp.StatusCode < 500 {
			// 4xx 客户端错误不重试
			return resp.StatusCode, lastErr
		}
	}
	return lastStatus, lastErr
}

func hasControlChar(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) >= 0
}

func setSafeHeader(h http.Header, k, v string) {
	k = strings.TrimSpace(k)
	if k == "" || hasControlChar(k) || hasControlChar(v) {
		return
	}
	if reservedOutboundHeaders[strings.ToLower(k)] {
		return
	}
	h.Set(k, v)
}
