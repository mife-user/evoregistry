package events

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func signWebhook(secret, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestWebhookBusPublishRetryAndServeHTTPCoverage(t *testing.T) {
	// Fail-closed without secret
	if _, err := NewWebhookBus(WebhookConfig{RequireSecret: true}); err == nil {
		t.Fatal("expected fail-closed error without signing secret")
	}

	var calls atomic.Int32
	var forceStatus atomic.Int32
	forceStatus.Store(http.StatusBadGateway)
	client := &http.Client{Transport: rtFunc(func(_ *http.Request) (*http.Response, error) {
		n := calls.Add(1)
		st := int(forceStatus.Load())
		if n >= 2 && st == http.StatusBadGateway {
			st = http.StatusOK
		}
		return &http.Response{
			StatusCode: st,
			Body:       io.NopCloser(strings.NewReader("ok")),
			Header:     make(http.Header),
		}, nil
	})}

	bus, err := NewWebhookBus(WebhookConfig{
		NodeID:        "node-wb-1",
		SigningSecret: "wb-secret-1",
		RequireSecret: true,
		HTTPClient:    client,
	})
	if err != nil {
		t.Fatalf("NewWebhookBus failed: %v", err)
	}
	defer func() { _ = bus.Close() }()

	if err := bus.AddEndpoint(WebhookEndpoint{
		URL:        "https://peer.example.com/ingest",
		EventTypes: []string{cloudevents.EventRoutePromoted},
		MaxRetries: 2,
		Timeout:    time.Second,
	}); err != nil {
		t.Fatalf("AddEndpoint failed: %v", err)
	}
	if err := bus.AddEndpoint(WebhookEndpoint{URL: "ftp://bad"}); err == nil {
		t.Fatal("expected error for invalid endpoint URL")
	}

	evt := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "src", "tool:a@s", map[string]any{"k": "v"})
	if err := bus.Publish(context.Background(), evt); err != nil {
		t.Fatalf("Publish retry->200 failed: %v", err)
	}
	if calls.Load() < 2 {
		t.Fatalf("expected retry on 502, got %d calls", calls.Load())
	}

	// 4xx does not retry
	calls.Store(0)
	forceStatus.Store(http.StatusBadRequest)
	evt2 := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "src", "tool:b@s", nil)
	if err := bus.Publish(context.Background(), evt2); err == nil {
		t.Fatal("expected error on 400 webhook response")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 4xx not to retry (1 call), got %d", got)
	}

	// ServeHTTP matrix: bad method, bad JSON, missing sig, valid sig, replay ignored
	serve := func(method, body, ts, sig string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/v1/events/ingest", strings.NewReader(body))
		if ts != "" {
			req.Header.Set(HeaderWebhookTimestamp, ts)
		}
		if sig != "" {
			req.Header.Set("X-EvoRegistry-Signature-256", sig)
		}
		bus.ServeHTTP(rec, req)
		return rec
	}
	if r := serve(http.MethodGet, "", "", ""); r.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET ingest expected 405, got %d", r.Code)
	}
	if r := serve(http.MethodPost, `{"id":"e1","type":"t"}`, "", ""); r.Code != http.StatusUnauthorized {
		t.Errorf("unsigned ingest expected 401, got %d", r.Code)
	}
	nowTS := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	goodBody := `{"id":"evt-in-1","type":"io.evoregistry.test","source":"peer","subject":"s"}`
	goodSig := signWebhook("wb-secret-1", nowTS, []byte(goodBody))
	if r := serve(http.MethodPost, goodBody, nowTS, goodSig); r.Code != http.StatusAccepted {
		t.Errorf("valid ingest expected 202, got %d (%s)", r.Code, r.Body.String())
	}
	// Replay of same event id -> ignored gracefully (200 duplicate_ignored)
	if r := serve(http.MethodPost, goodBody, nowTS, goodSig); r.Code != http.StatusOK {
		t.Errorf("replay ingest expected 200, got %d", r.Code)
	}
	// NodeID, RemoveEndpoint, RecentEvents, auto node ID
	if bus.NodeID() != "node-wb-1" {
		t.Errorf("unexpected NodeID: %q", bus.NodeID())
	}
	if len(bus.RecentEvents(5)) == 0 {
		t.Error("expected non-empty RecentEvents")
	}
	bus.RemoveEndpoint("https://peer.example.com/ingest")
	bus.RemoveEndpoint("https://missing.example.com/ingest")
	autoBus, err := NewWebhookBus(WebhookConfig{})
	if err != nil || autoBus.NodeID() == "" {
		t.Errorf("expected auto-generated NodeID, got %q err=%v", autoBus.NodeID(), err)
	} else {
		_ = autoBus.Close()
	}
}
