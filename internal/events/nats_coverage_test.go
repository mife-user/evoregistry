package events

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/pkg/cloudevents"
)

func startFakeNATSServer(t *testing.T) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	return func(_ context.Context, _, _ string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer func() { _ = s.Close() }()
			_, _ = fmt.Fprint(s, "INFO {\"server_id\":\"fake\",\"version\":\"2.10\"}\r\n")
			br := bufio.NewReader(s)
			var lastSubSID string
			var lastSubj string
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				line = strings.TrimRight(line, "\r\n")
				switch {
				case strings.HasPrefix(line, "CONNECT "):
					// no-op
				case line == "PING":
					_, _ = fmt.Fprint(s, "PONG\r\n")
				case strings.HasPrefix(line, "SUB "):
					parts := strings.Fields(line)
					if len(parts) >= 3 {
						lastSubj = parts[1]
						lastSubSID = parts[len(parts)-1]
					}
				case strings.HasPrefix(line, "PUB "):
					parts := strings.Fields(line)
					if len(parts) < 3 {
						continue
					}
					var n int
					_, _ = fmt.Sscanf(parts[len(parts)-1], "%d", &n)
					payload := make([]byte, n+2)
					if _, err := io.ReadFull(br, payload); err != nil {
						return
					}
					body := payload[:n]
					// Echo back to matching SUB if present
					if lastSubSID != "" && (lastSubj == ">" || strings.HasSuffix(lastSubj, ".>") || lastSubj == parts[1]) {
						_, _ = fmt.Fprintf(s, "MSG %s %s %d\r\n%s\r\n", parts[1], lastSubSID, len(body), body)
					}
				case strings.HasPrefix(line, "HPUB "):
					parts := strings.Fields(line)
					if len(parts) < 4 {
						continue
					}
					var hdrLen, totalN int
					_, _ = fmt.Sscanf(parts[len(parts)-2], "%d", &hdrLen)
					_, _ = fmt.Sscanf(parts[len(parts)-1], "%d", &totalN)
					payload := make([]byte, totalN+2)
					if _, err := io.ReadFull(br, payload); err != nil {
						return
					}
					if hdrLen >= 0 && hdrLen <= totalN {
						body := payload[hdrLen:totalN]
						if lastSubSID != "" && (lastSubj == ">" || strings.HasSuffix(lastSubj, ".>") || lastSubj == parts[1]) {
							_, _ = fmt.Fprintf(s, "MSG %s %s %d\r\n%s\r\n", parts[1], lastSubSID, len(body), body)
						}
					}
				case strings.HasPrefix(line, "UNSUB "):
					// no-op
				}
			}
		}()
		return c, nil
	}
}

func TestNATSBusPipeLifecycleAndErrorsCoverage(t *testing.T) {
	if _, err := NewNATSBus(NATSConfig{}); err == nil {
		t.Error("expected error for empty URL")
	}
	if _, err := NewNATSBus(NATSConfig{URL: "http://bad-scheme"}); err == nil {
		t.Error("expected error for invalid scheme")
	}

	dial := startFakeNATSServer(t)
	bus, err := NewNATSBus(NATSConfig{
		URL:           "nats://fake-nats:4222",
		SubjectPrefix: "evo.cov",
		QueueGroup:    "workers",
		DisableEcho:   false,
		MaxKeep:       10,
		DialContext:   dial,
	})
	if err != nil {
		t.Fatalf("NewNATSBus failed: %v", err)
	}
	defer func() { _ = bus.Close() }()

	received := make(chan cloudevents.Event, 2)
	bus.Subscribe(cloudevents.EventRoutePromoted, func(_ context.Context, e cloudevents.Event) error {
		received <- e
		return nil
	})
	evt := cloudevents.NewEvent(cloudevents.EventRoutePromoted, "src", "tool:nats@s", map[string]any{"k": "v"})
	if err := bus.Publish(context.Background(), evt); err != nil {
		t.Fatalf("NATS Publish failed: %v", err)
	}
	select {
	case got := <-received:
		if got.ID != evt.ID {
			t.Errorf("expected event id %q, got %q", evt.ID, got.ID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for echoed NATS event")
	}
	if recent := bus.RecentEvents(5); len(recent) == 0 {
		t.Error("expected non-empty RecentEvents")
	}

	// Publish after Close fails cleanly
	if err := bus.Close(); err != nil {
		t.Fatalf("NATS Close failed: %v", err)
	}
	if err := bus.Publish(context.Background(), evt); err == nil {
		t.Error("expected error publishing on closed NATSBus")
	}
}
