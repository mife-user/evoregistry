package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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

func TestSignAndVerifyPayload(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	ts := strconv.FormatInt(now.Unix(), 10)
	body := []byte(`{"delivery_id":"dlv-1","action":"audit_pass"}`)
	secret := "top-secret-hmac-key"

	sig := SignPayload(secret, ts, body)
	if !strings.HasPrefix(sig, "sha256=") {
		t.Fatalf("expected sha256= prefix, got %q", sig)
	}
	if err := VerifyPayload(secret, ts, sig, body, now, 5*time.Minute); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}

	// 篡改 body 必须失败
	if err := VerifyPayload(secret, ts, sig, []byte(`{"tampered":true}`), now, 5*time.Minute); err == nil {
		t.Fatal("expected tampered body to fail verification")
	}
	// 空密钥 Fail-Closed
	if err := VerifyPayload("", ts, sig, body, now, 5*time.Minute); err == nil {
		t.Fatal("expected empty secret to fail closed")
	}
	// 过期时间戳
	oldTS := strconv.FormatInt(now.Add(-10*time.Minute).Unix(), 10)
	oldSig := SignPayload(secret, oldTS, body)
	if err := VerifyPayload(secret, oldTS, oldSig, body, now, 5*time.Minute); err == nil {
		t.Fatal("expected stale timestamp to fail verification")
	}
	// 未来超偏斜时间戳
	futureTS := strconv.FormatInt(now.Add(10*time.Minute).Unix(), 10)
	futureSig := SignPayload(secret, futureTS, body)
	if err := VerifyPayload(secret, futureTS, futureSig, body, now, 5*time.Minute); err == nil {
		t.Fatal("expected future skewed timestamp to fail verification")
	}
}

func TestOfficialPluginFormatters(t *testing.T) {
	evt := cloudevents.NewEvent(
		cloudevents.EventEvolutionQuarantined,
		"evoregistry://darwin",
		"production/tool:pay",
		map[string]any{"reason": "3 consecutive failures"},
	)

	// 1. WeCom
	wecomBody, ct, _, err := FormatPluginPayload(Rule{
		NamespacePattern: "production/*",
		Plugin:           "wecom_bot",
		MentionedList:    []string{"oncall-alice"},
	}, evt, "dlv-wecom", "https://reg.example/v1/policy/callback")
	if err != nil || ct != "application/json" {
		t.Fatalf("wecom format failed: err=%v ct=%s", err, ct)
	}
	var wecomMap map[string]any
	if err := json.Unmarshal(wecomBody, &wecomMap); err != nil || wecomMap["msgtype"] != "markdown" {
		t.Fatalf("unexpected wecom payload: %s", string(wecomBody))
	}
	md := wecomMap["markdown"].(map[string]any)["content"].(string)
	if !strings.Contains(md, "<@oncall-alice>") || !strings.Contains(md, "CRITICAL") {
		t.Fatalf("wecom markdown missing mention or severity: %s", md)
	}

	// 2. Slack
	slackBody, _, _, err := FormatPluginPayload(Rule{
		NamespacePattern: "production/*",
		Plugin:           "slack_alert",
		Channel:          "#ai-ops",
	}, evt, "dlv-slack", "")
	if err != nil {
		t.Fatalf("slack format failed: %v", err)
	}
	var slackMap map[string]any
	if err := json.Unmarshal(slackBody, &slackMap); err != nil || slackMap["channel"] != "#ai-ops" {
		t.Fatalf("unexpected slack payload: %s", string(slackBody))
	}
	if _, ok := slackMap["blocks"].([]any); !ok {
		t.Fatalf("expected slack Block Kit blocks array: %s", string(slackBody))
	}

	// 3. PagerDuty trigger vs resolve
	pdBody, _, _, err := FormatPluginPayload(Rule{
		NamespacePattern: "production/*",
		Plugin:           "pagerduty_alert",
		RoutingKey:       "pd-routing-123",
		EscalationPolicy: "agent-platform-team",
	}, evt, "dlv-pd", "")
	if err != nil {
		t.Fatalf("pagerduty format failed: %v", err)
	}
	var pdMap map[string]any
	if err := json.Unmarshal(pdBody, &pdMap); err != nil || pdMap["event_action"] != "trigger" || pdMap["routing_key"] != "pd-routing-123" {
		t.Fatalf("unexpected pagerduty trigger payload: %s", string(pdBody))
	}
	pdPayload := pdMap["payload"].(map[string]any)
	if pdPayload["severity"] != "critical" {
		t.Fatalf("expected critical severity for quarantine, got %v", pdPayload["severity"])
	}

	resolveEvt := cloudevents.NewEvent(cloudevents.EventRouteUnquarantined, "evoregistry://alias", "production/tool:pay", nil)
	pdResBody, _, _, _ := FormatPluginPayload(Rule{Plugin: "pagerduty"}, resolveEvt, "dlv-pd2", "")
	var pdResMap map[string]any
	_ = json.Unmarshal(pdResBody, &pdResMap)
	if pdResMap["event_action"] != "resolve" {
		t.Fatalf("expected resolve action for unquarantined event, got %v", pdResMap["event_action"])
	}

	// 4. Custom BYO Webhook
	byoBody, _, _, err := FormatPluginPayload(Rule{
		NamespacePattern: "production/*",
		Plugin:           "custom_webhook",
		Async:            true,
	}, evt, "dlv-byo", "https://reg.example/v1/policy/callback")
	if err != nil {
		t.Fatalf("custom_webhook format failed: %v", err)
	}
	var byo BYOWebhookPayload
	if err := json.Unmarshal(byoBody, &byo); err != nil || byo.DeliveryID != "dlv-byo" || !byo.Async {
		t.Fatalf("unexpected BYOWebhookPayload: %+v", byo)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestLiveDeliveryHMACRetryAndSSRFGuards(t *testing.T) {
	// 1. SSRF 与重定向拦截
	if _, err := validateWebhookURL("http://127.0.0.1:8080/hook", false); err == nil {
		t.Fatal("expected loopback blocked by SSRF guard")
	}
	if _, err := validateWebhookURL("http://169.254.169.254/latest/meta-data", false); err == nil {
		t.Fatal("expected metadata IP blocked by SSRF guard")
	}
	if _, err := validateWebhookURL("http://user:pass@example.com/hook", false); err == nil {
		t.Fatal("expected embedded credentials blocked")
	}

	redirClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			http.Redirect(rec, r, "http://127.0.0.1:9/evil", http.StatusFound)
			return rec.Result(), nil
		}),
	}

	_, err := dispatchWebhook(context.Background(), DeliveryConfig{
		LiveDelivery:    true,
		AllowPrivateIPs: true,
		HTTPClient:      redirClient,
	}, Rule{
		Plugin:     "custom_webhook",
		WebhookURL: "http://policy-target.example/hook",
	}, cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "src", "prod/t", nil), "dlv-redir", "", "sec")
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect blocked error, got %v", err)
	}

	// 2. 真实投递 + 保留头不可覆盖 + 5xx 重试 + HMAC 验签
	var attempts atomic.Int32
	var receivedSig, receivedTS, receivedDelivery, receivedCustom string
	var receivedBody []byte
	secret := "enterprise-webhook-secret"

	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			n := attempts.Add(1)
			b, _ := io.ReadAll(r.Body)
			rec := httptest.NewRecorder()
			if n == 1 {
				rec.WriteHeader(http.StatusBadGateway)
				_, _ = rec.Write([]byte("transient 502"))
				return rec.Result(), nil
			}
			receivedSig = r.Header.Get(HeaderSignature)
			receivedTS = r.Header.Get(HeaderTimestamp)
			receivedDelivery = r.Header.Get(HeaderDeliveryID)
			receivedCustom = r.Header.Get("X-Cluster-Env")
			receivedBody = b
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		}),
	}

	eng := NewEngine([]Rule{{
		NamespacePattern: "production/*",
		TriggerEvent:     cloudevents.EventArtifactDraftCreated,
		Plugin:           "custom_webhook",
		WebhookURL:       "http://policy-target.example/hook",
		Async:            true,
		MaxRetries:       2,
		Headers: map[string]string{
			"X-Cluster-Env":   "staging-pool",
			HeaderSignature:   "sha256=spoofed", // 必须被忽略
			HeaderDeliveryID:  "spoofed-dlv",    // 必须被忽略
			"X-CRLF-Injected": "bad\r\nheader",  // 必须被忽略
		},
	}})
	eng.SetDeliveryConfig(DeliveryConfig{
		LiveDelivery:    true,
		SigningSecret:   secret,
		CallbackBaseURL: "https://reg.example/v1/policy/callback",
		AllowPrivateIPs: true,
		HTTPClient:      mockClient,
	})

	var handledCount atomic.Int32
	eng.SetCallbackHandler(func(_ context.Context, cb CallbackRequest, rec CallbackRecord) error {
		handledCount.Add(1)
		if cb.Action != "audit_pass" || rec.Plugin != "custom_webhook" {
			t.Errorf("unexpected callback payload: cb=%+v rec=%+v", cb, rec)
		}
		return nil
	})

	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "evoregistry://ledger", "production/tool:a", map[string]any{"k": "v"})
	if err := eng.HandleEvent(context.Background(), evt); err != nil {
		t.Fatalf("HandleEvent failed: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 1 retry after 502 (total 2 attempts), got %d", attempts.Load())
	}
	if receivedCustom != "staging-pool" {
		t.Fatalf("expected custom header X-Cluster-Env, got %q", receivedCustom)
	}
	if receivedDelivery == "" || receivedDelivery == "spoofed-dlv" {
		t.Fatalf("expected genuine delivery ID, got %q", receivedDelivery)
	}
	if err := VerifyPayload(secret, receivedTS, receivedSig, receivedBody, time.Now().UTC(), 5*time.Minute); err != nil {
		t.Fatalf("outbound HMAC signature verification failed: %v", err)
	}

	// 3. 双向异步回调：错误签名 -> 401
	cbBody, _ := json.Marshal(CallbackRequest{
		DeliveryID: receivedDelivery,
		EventID:    evt.ID,
		Action:     "audit_pass",
		Summary:    "secops scan ok",
	})
	badReq := httptest.NewRequest(http.MethodPost, "/v1/policy/callback", bytes.NewReader(cbBody))
	badTS := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	badReq.Header.Set(HeaderTimestamp, badTS)
	badReq.Header.Set(HeaderSignature, "sha256=deadbeef")
	badRec := httptest.NewRecorder()
	eng.ServeCallbackHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad signature, got %d (%s)", badRec.Code, badRec.Body.String())
	}

	// 4. 并发重放回调同一 delivery_id -> 仅允许一次 200 OK，其余 409 Conflict
	var wg sync.WaitGroup
	var okCount, conflictCount atomic.Int32
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/v1/policy/callback", bytes.NewReader(cbBody))
			ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
			req.Header.Set(HeaderTimestamp, ts)
			req.Header.Set(HeaderSignature, SignPayload(secret, ts, cbBody))
			rec := httptest.NewRecorder()
			eng.ServeCallbackHTTP(rec, req)
			switch rec.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusConflict:
				conflictCount.Add(1)
			default:
				t.Errorf("unexpected concurrent callback status %d: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 1 || conflictCount.Load() != 5 || handledCount.Load() != 1 {
		t.Fatalf("expected exactly 1 accepted callback and 5 conflicts, got ok=%d conflict=%d handled=%d",
			okCount.Load(), conflictCount.Load(), handledCount.Load())
	}

	stats := eng.Stats()
	if stats.DeliveredTotal != 1 || stats.CallbacksReceivedTotal != 1 || stats.CallbacksRejectedTotal != 6 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	cbs := eng.PendingCallbacks()
	if len(cbs) != 1 || cbs[0].Status != callbackStatusDone || cbs[0].Secret != "" {
		t.Fatalf("unexpected callback records: %+v", cbs)
	}

	// 5. 回归验证：保留头 content-type 不可覆盖、控制字符头忽略、特殊网段 SSRF 拦截与 PagerDuty severity 归一化
	if _, err := validateWebhookURL("http://0.0.0.1/hook", false); err == nil {
		t.Fatal("expected 0.0.0.1 blocked by SSRF guard")
	}
	if _, err := validateWebhookURL("http://198.18.0.1/hook", false); err == nil {
		t.Fatal("expected 198.18.0.1 blocked by SSRF guard")
	}
	hdr := make(http.Header)
	setSafeHeader(hdr, "Content-Type", "text/plain")
	setSafeHeader(hdr, "X-Null", "bad\x00val")
	if hdr.Get("Content-Type") != "" || hdr.Get("X-Null") != "" {
		t.Fatalf("expected reserved/control-char headers dropped, got %+v", hdr)
	}
	if got := normalizePagerDutySeverity("high"); got != "error" {
		t.Fatalf("expected high -> error, got %q", got)
	}
	if got := normalizePagerDutySeverity("unknown-sev"); got != "info" {
		t.Fatalf("expected unknown -> info, got %q", got)
	}
	if got := truncateUTF8Bytes("你好世界", 7); got != "你好" {
		t.Fatalf("expected UTF-8 safe truncation to 2 chars (6 bytes), got %q", got)
	}
}

func TestDispatchWebhookShortCircuitsSSRFWithoutRetry(t *testing.T) {
	evt := cloudevents.NewEvent(cloudevents.EventEvolutionQuarantined, "core", "tool:a", nil)
	start := time.Now()
	_, err := dispatchWebhook(
		context.Background(),
		DeliveryConfig{AllowPrivateIPs: false},
		Rule{WebhookURL: "http://169.254.169.254/hook", Plugin: "webhook"},
		evt,
		"dlv-ssrf",
		"",
		"secret",
	)
	if err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Fatalf("expected SSRF rejection, got %v", err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("expected immediate SSRF short-circuit, took %s", time.Since(start))
	}
}

func TestH108H109PolicyHardening(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	body := []byte(`{"delivery_id":"dlv-1"}`)
	secret := "policy-secret"

	// 1. math.MinInt64 / 极远未来与极远过去时间戳溢出绕过必须被拦截
	for _, ts := range []string{"9223372036854775807", "-9223372036854775808", "253402300799"} {
		sig := SignPayload(secret, ts, body)
		if err := VerifyPayload(secret, ts, sig, body, now, 5*time.Minute); err == nil {
			t.Fatalf("expected extreme timestamp %s rejected without overflow", ts)
		}
	}

	// 2. dispatchWebhook 空密钥 Fail-Closed
	evt := cloudevents.NewEvent(cloudevents.EventArtifactDraftCreated, "core", "sha256:abc123", nil)
	if _, err := dispatchWebhook(context.Background(), DeliveryConfig{AllowPrivateIPs: true}, Rule{
		Plugin:     "custom_webhook",
		WebhookURL: "http://policy-target.example/hook",
	}, evt, "dlv-empty-sec", "", "   "); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty secret fail-closed, got %v", err)
	}

	// 3. 回调绑定校验：ContentHash / EventID 不匹配或 hash 绑定缺失 ContentHash 返回 400
	eng := NewEngine(nil)
	eng.SetDeliveryConfig(DeliveryConfig{SigningSecret: secret})
	eng.RegisterPendingCallback(CallbackRecord{
		DeliveryID: "dlv-hash-bound",
		EventID:    "evt-expected",
		Subject:    "sha256:expected-hash",
		Plugin:     "custom_webhook",
	})
	sendCB := func(cb CallbackRequest) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(cb)
		ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
		req := httptest.NewRequest(http.MethodPost, "/v1/policy/callback", bytes.NewReader(raw))
		req.Header.Set(HeaderTimestamp, ts)
		req.Header.Set(HeaderSignature, SignPayload(secret, ts, raw))
		rec := httptest.NewRecorder()
		eng.ServeCallbackHTTP(rec, req)
		return rec
	}
	if r := sendCB(CallbackRequest{DeliveryID: "dlv-hash-bound", EventID: "evt-wrong", ContentHash: "sha256:expected-hash", Action: "audit_pass"}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for event_id mismatch, got %d %s", r.Code, r.Body.String())
	}
	if r := sendCB(CallbackRequest{DeliveryID: "dlv-hash-bound", EventID: "evt-expected", ContentHash: "sha256:other-hash", Action: "audit_pass"}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for content_hash mismatch, got %d %s", r.Code, r.Body.String())
	}
	if r := sendCB(CallbackRequest{DeliveryID: "dlv-hash-bound", EventID: "evt-expected", Action: "audit_pass"}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing content_hash on hash-bound delivery, got %d %s", r.Code, r.Body.String())
	}
	if r := sendCB(CallbackRequest{DeliveryID: "dlv-hash-bound", EventID: "evt-expected", ContentHash: "sha256:expected-hash", Action: "audit_pass"}); r.Code != http.StatusOK {
		t.Fatalf("expected 200 for matching hash-bound callback, got %d %s", r.Code, r.Body.String())
	}

	// 4. WeCom / Slack Markdown 与 Slack 特殊标签注入转义（含 Severity / MentionedList / Channel）
	injectEvt := cloudevents.NewEvent(
		cloudevents.EventEvolutionQuarantined,
		"evoregistry://darwin",
		"prod/tool:<!channel>`bad`\n[click](https://evil.example)",
		map[string]any{"reason": "<!here> <https://evil.example|fake> `cmd`\n>spoof"},
	)
	wecomRaw, _, _, err := FormatPluginPayload(Rule{
		Plugin:           "wecom",
		NamespacePattern: "prod/*",
		Severity:         "<!channel>critical",
		MentionedList:    []string{"alice[evil](http://x)<!here>"},
	}, injectEvt, "dlv-esc", "")
	if err != nil {
		t.Fatal(err)
	}
	var wecomMap map[string]any
	_ = json.Unmarshal(wecomRaw, &wecomMap)
	wecomMD := wecomMap["markdown"].(map[string]any)["content"].(string)
	if strings.Contains(wecomMD, "<!channel>") || strings.Contains(wecomMD, "<!here>") || strings.Contains(wecomMD, "[click]") || strings.Contains(wecomMD, "[evil]") {
		t.Fatalf("wecom markdown did not escape untrusted markup: %s", wecomMD)
	}

	slackRaw, _, _, err := FormatPluginPayload(Rule{
		Plugin:           "slack",
		NamespacePattern: "prod/*",
		Severity:         "<!everyone>",
		Channel:          "#ops\r\n<!channel>",
	}, injectEvt, "dlv-esc", "")
	if err != nil {
		t.Fatal(err)
	}
	slackStr := string(slackRaw)
	if strings.Contains(slackStr, "<!channel>") || strings.Contains(slackStr, "<!here>") || strings.Contains(slackStr, "<!everyone>") || strings.Contains(slackStr, "<https://evil.example|fake>") {
		t.Fatalf("slack mrkdwn did not escape untrusted tags: %s", slackStr)
	}

	// 5. 大写 SHA256: 前缀与缺失 event_id 必须拒绝
	eng.RegisterPendingCallback(CallbackRecord{
		DeliveryID: "dlv-upper-hash",
		EventID:    "evt-upper",
		Subject:    "SHA256:UPPERHASH",
		Plugin:     "custom_webhook",
	})
	if r := sendCB(CallbackRequest{DeliveryID: "dlv-upper-hash", Action: "audit_pass", ContentHash: "SHA256:UPPERHASH"}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing event_id, got %d %s", r.Code, r.Body.String())
	}
	if r := sendCB(CallbackRequest{DeliveryID: "dlv-upper-hash", EventID: "evt-upper", Action: "audit_pass"}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for uppercase SHA256: missing content_hash, got %d %s", r.Code, r.Body.String())
	}
}
