package policy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/events"
	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func TestPolicyEngineThrottleDedupeLiveDeliveryAndCallbacksCoverage(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rules := []Rule{
		{
			NamespacePattern:   "tool:*",
			TriggerEvent:       cloudevents.EventEvolutionQuarantined,
			Plugin:             "oncall",
			WebhookURL:         "https://hooks.example.com/alert",
			TimeoutMS:          2000,
			RateLimitPerMinute: 1,
			DedupeWindowSec:    30,
			Async:              true,
			CallbackURL:        "https://evo.example.com/v1/policy/callback",
		},
	}
	eng := NewEngineWithClock(rules, clock)
	var liveStatus = http.StatusOK
	var liveErr error
	eng.SetDeliveryConfig(DeliveryConfig{
		LiveDelivery:     true,
		SigningSecret:    "pol-secret-cov",
		CallbackBaseURL:  "https://evo.example.com/v1/policy/callback",
		MaxSignatureSkew: 5 * time.Minute,
		CallbackTTL:      10 * time.Minute,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			if liveErr != nil {
				return nil, liveErr
			}
			return &http.Response{
				StatusCode: liveStatus,
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
				Header:     make(http.Header),
			}, nil
		})},
	})
	if !eng.LiveDeliveryEnabled() {
		t.Fatal("expected LiveDeliveryEnabled true")
	}
	eng.SetLiveDeliveryEnabled(false)
	if eng.LiveDeliveryEnabled() {
		t.Fatal("expected LiveDeliveryEnabled false")
	}
	eng.SetLiveDeliveryEnabled(true)

	// 1. Live delivery success + duplicate event skip + dedupe + rate limit
	evt1 := cloudevents.NewEvent(cloudevents.EventEvolutionQuarantined, "src", "tool:a", nil)
	if err := eng.HandleEvent(context.Background(), evt1); err != nil {
		t.Fatal(err)
	}
	// Same event ID -> ignored
	_ = eng.HandleEvent(context.Background(), evt1)
	// Different event ID inside dedupe window -> deduplicated
	evt2 := cloudevents.NewEvent(cloudevents.EventEvolutionQuarantined, "src", "tool:a", nil)
	_ = eng.HandleEvent(context.Background(), evt2)
	// Advance past dedupe window but still inside 1-min rate limit window -> rate_limited
	now = now.Add(35 * time.Second)
	evt3 := cloudevents.NewEvent(cloudevents.EventEvolutionQuarantined, "src", "tool:a", nil)
	_ = eng.HandleEvent(context.Background(), evt3)
	// Advance past rate limit window & simulate delivery error
	now = now.Add(40 * time.Second)
	liveErr = errors.New("network down")
	evt4 := cloudevents.NewEvent(cloudevents.EventEvolutionQuarantined, "src", "tool:a", nil)
	_ = eng.HandleEvent(context.Background(), evt4)

	stats := eng.Stats()
	if stats.DeliveredTotal < 1 || stats.DeduplicatedTotal < 1 || stats.ThrottledTotal < 1 || stats.FailedTotal < 1 {
		t.Fatalf("unexpected policy stats: %+v", stats)
	}
	if len(eng.Logs()) < 4 {
		t.Fatalf("expected >=4 policy dispatch logs, got %d", len(eng.Logs()))
	}

	// 2. Callback lifecycle & ServeCallbackHTTP error matrix
	var handlerCalled bool
	eng.SetCallbackHandler(func(_ context.Context, cb CallbackRequest, _ CallbackRecord) error {
		if cb.Action == "reject" {
			return errors.New("handler boom")
		}
		handlerCalled = true
		return nil
	})
	eng.RegisterPendingCallback(CallbackRecord{
		DeliveryID: "dlv-1",
		EventID:    "evt-cb-1",
		EventType:  cloudevents.EventEvolutionQuarantined,
		Subject:    "sha256:abc123",
		Plugin:     "oncall",
		Secret:     "cb-sec",
	})
	if len(eng.PendingCallbacks()) == 0 {
		t.Fatal("expected pending callback registered")
	}

	sign := func(body string) (string, string) {
		ts := strconv.FormatInt(now.Unix(), 10)
		return ts, SignPayload("cb-sec", ts, []byte(body))
	}
	serve := func(method, body, ts, sig string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/v1/policy/callback", strings.NewReader(body))
		if ts != "" {
			req.Header.Set(HeaderTimestamp, ts)
		}
		if sig != "" {
			req.Header.Set(HeaderSignature, sig)
		}
		eng.ServeCallbackHTTP(rec, req)
		return rec
	}

	if r := serve(http.MethodGet, "", "", ""); r.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET callback expected 405, got %d", r.Code)
	}
	if r := serve(http.MethodPost, string(bytes.Repeat([]byte("a"), maxCallbackBodyBytes+10)), "", ""); r.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized callback expected 413, got %d", r.Code)
	}
	if r := serve(http.MethodPost, "{bad", "", ""); r.Code != http.StatusBadRequest {
		t.Errorf("invalid JSON callback expected 400, got %d", r.Code)
	}
	if r := serve(http.MethodPost, `{"action":"ack"}`, "", ""); r.Code != http.StatusBadRequest {
		t.Errorf("missing delivery_id expected 400, got %d", r.Code)
	}
	if r := serve(http.MethodPost, `{"delivery_id":"dlv-1","action":"bogus"}`, "", ""); r.Code != http.StatusBadRequest {
		t.Errorf("invalid action expected 400, got %d", r.Code)
	}
	if r := serve(http.MethodPost, `{"delivery_id":"dlv-1","action":"ack"}`, "", ""); r.Code != http.StatusUnauthorized {
		t.Errorf("unsigned callback expected 401, got %d", r.Code)
	}
	// Unknown delivery_id signed with global secret
	unkBody := `{"delivery_id":"dlv-unk","action":"ack"}`
	uTS := strconv.FormatInt(now.Unix(), 10)
	uSig := SignPayload("pol-secret-cov", uTS, []byte(unkBody))
	if r := serve(http.MethodPost, unkBody, uTS, uSig); r.Code != http.StatusNotFound {
		t.Errorf("unknown delivery_id expected 404, got %d", r.Code)
	}
	// Mismatched event_id / plugin / missing content_hash for hash-bound subject
	for _, badBody := range []string{
		`{"delivery_id":"dlv-1","event_id":"wrong","action":"ack"}`,
		`{"delivery_id":"dlv-1","event_id":"evt-cb-1","plugin":"other","action":"ack"}`,
		`{"delivery_id":"dlv-1","event_id":"evt-cb-1","content_hash":"sha256:other","action":"approve"}`,
		`{"delivery_id":"dlv-1","event_id":"evt-cb-1","action":"approve"}`,
	} {
		ts, sig := sign(badBody)
		if r := serve(http.MethodPost, badBody, ts, sig); r.Code != http.StatusBadRequest {
			t.Errorf("bad callback %s expected 400, got %d (%s)", badBody, r.Code, r.Body.String())
		}
	}
	// Handler failure resets status to pending (500)
	errBody := `{"delivery_id":"dlv-1","event_id":"evt-cb-1","content_hash":"sha256:abc123","action":"reject"}`
	eTS, eSig := sign(errBody)
	if r := serve(http.MethodPost, errBody, eTS, eSig); r.Code != http.StatusInternalServerError {
		t.Errorf("handler error expected 500, got %d", r.Code)
	}
	// Valid callback accepted (200)
	okBody := `{"delivery_id":"dlv-1","event_id":"evt-cb-1","content_hash":"sha256:abc123","action":"approve","summary":"lgtm"}`
	oTS, oSig := sign(okBody)
	if r := serve(http.MethodPost, okBody, oTS, oSig); r.Code != http.StatusOK || !handlerCalled {
		t.Errorf("valid callback expected 200 & handler called, got %d (%s)", r.Code, r.Body.String())
	}
	// Replay rejected (409)
	if r := serve(http.MethodPost, okBody, oTS, oSig); r.Code != http.StatusConflict {
		t.Errorf("replay callback expected 409, got %d", r.Code)
	}
	// Expired callback rejected (410)
	eng.RegisterPendingCallback(CallbackRecord{
		DeliveryID: "dlv-exp",
		EventID:    "evt-exp",
		Subject:    "tool:exp",
		Secret:     "cb-sec",
		ExpiresAt:  now.Add(-time.Second),
	})
	expBody := `{"delivery_id":"dlv-exp","event_id":"evt-exp","action":"ack"}`
	xTS, xSig := sign(expBody)
	if r := serve(http.MethodPost, expBody, xTS, xSig); r.Code != http.StatusGone {
		t.Errorf("expired callback expected 410, got %d", r.Code)
	}

	// RegisterSubscriptions, pruneAlertMapsLocked, registerCallbackLocked eviction, truncateRunes
	eng.RegisterSubscriptions(events.NewMemoryBus(4))
	eng.mu.Lock()
	for i := 0; i < maxRateLimitKeys+5; i++ {
		k := "k-" + strconv.Itoa(i)
		if i%2 == 0 {
			eng.dedupeUntil[k] = now.Add(-time.Minute)
			eng.rateWindows[k] = []time.Time{now.Add(-2 * time.Minute)}
		} else {
			eng.dedupeUntil[k] = now.Add(time.Minute)
			eng.rateWindows[k] = []time.Time{now}
		}
	}
	eng.pruneAlertMapsLocked(now)
	eng.callbacks = make(map[string]CallbackRecord, maxPendingCallbacks+2)
	for i := 0; i < maxPendingCallbacks; i++ {
		st := callbackStatusPending
		exp := now.Add(time.Hour)
		if i%4 == 0 {
			st = callbackStatusDone
			exp = now.Add(-time.Minute)
		}
		eng.callbacks["cb-"+strconv.Itoa(i)] = CallbackRecord{
			DeliveryID: "cb-" + strconv.Itoa(i),
			Status:     st,
			CreatedAt:  now.Add(time.Duration(i) * time.Millisecond),
			ExpiresAt:  exp,
		}
	}
	eng.registerCallbackLocked(CallbackRecord{DeliveryID: "cb-new", Status: callbackStatusPending, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, now)
	// Also trigger FIFO eviction when all entries are live pending
	eng.callbacks = make(map[string]CallbackRecord, maxPendingCallbacks+2)
	for i := 0; i < maxPendingCallbacks; i++ {
		eng.callbacks["live-"+strconv.Itoa(i)] = CallbackRecord{
			DeliveryID: "live-" + strconv.Itoa(i),
			Status:     callbackStatusPending,
			CreatedAt:  now.Add(time.Duration(i) * time.Millisecond),
			ExpiresAt:  now.Add(time.Hour),
		}
	}
	eng.registerCallbackLocked(CallbackRecord{DeliveryID: "live-new", Status: callbackStatusPending, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, now)
	if len(eng.callbacks) > maxPendingCallbacks {
		t.Errorf("expected callbacks evicted to <= %d, got %d", maxPendingCallbacks, len(eng.callbacks))
	}
	eng.mu.Unlock()
	if got := truncateRunes("hello world", 5); !strings.HasPrefix(got, "hello") {
		t.Errorf("unexpected truncateRunes ascii = %q", got)
	}
	if got := truncateRunes("你好世界测试", 3); got == "" {
		t.Error("expected non-empty rune truncation")
	}
	if got := truncateRunes("short", 100); got != "short" {
		t.Errorf("expected short string unchanged, got %q", got)
	}
}
