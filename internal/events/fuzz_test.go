package events

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func FuzzRESPAndNATSLine(f *testing.F) {
	seeds := [][]byte{
		[]byte("INFO {\"server_id\":\"s1\",\"version\":\"2.10\"}\r\nPING\r\n+OK\r\n"),
		[]byte("MSG evo.test 1 5\r\nhello\r\n"),
		[]byte("MSG evo.inbox 1 5\r\nhello\r\n"),
		[]byte("HMSG evo.test 1 12 17\r\nNATS/1.0\r\n\r\nhello\r\n"),
		[]byte("MSG evo.test 1 8388608\r\n"), // Truncated 8 MiB frame (must NOT blindly allocate)
		[]byte("MSG evo.test 1 +5\r\nhello\r\n"),
		[]byte("HMSG evo.test 1 -0 5\r\nhello\r\n"),
		[]byte("MSG evo.test 1 -5\r\n\r\n"),
		[]byte("HMSG evo.test 1 999999999 999999999\r\n"),
		[]byte(strings.Repeat("A", maxNATSLineBytes+16)),
		[]byte("evo.bad\x00subject\r\n"),
		[]byte("MSG a.b 1 0\r\n\r\n"),
		[]byte("HMSG a.b 1 10 5\r\n12345\r\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128*1024 {
			return
		}
		start := time.Now()

		br := bufio.NewReader(bytes.NewReader(data))
		for i := 0; i < 32; i++ {
			line, err := readNATSLineBounded(br, maxNATSLineBytes)
			if err != nil {
				break
			}
			if len(line) > maxNATSLineBytes {
				t.Fatalf("readNATSLineBounded returned line len %d > %d", len(line), maxNATSLineBytes)
			}
		}

		sub := string(data)
		if len(sub) > 512 {
			sub = sub[:512]
		}
		_ = hasNATSControlOrSpace(sub)
		_ = isValidNATSLiteralSubject(sub)
		san := sanitizeHeaderValue(sub)
		for i := 0; i < len(san); i++ {
			if san[i] < 0x20 || san[i] == 0x7f {
				t.Fatalf("sanitizeHeaderValue left control byte 0x%02x in %q", san[i], san)
			}
		}

		inboxCh := make(chan []byte, 1)
		bus := &NATSBus{
			subjectPrefix: "evo",
			inboxes:       map[string]inboxEntry{"evo.inbox": {sid: "1", ch: inboxCh}},
			dispatchCh:    make(chan natsIncoming, 1),
			closeCtx:      context.Background(),
		}
		_, _ = bus.publishSubjectForEvent(sub)
		_, _ = bus.subscribeSubjectForEvent(sub)

		msgBR := bufio.NewReader(bytes.NewReader(data))
		if line, err := readNATSLineBounded(msgBR, maxNATSLineBytes); err == nil && strings.HasSuffix(line, "\r\n") {
			trimmed := strings.TrimSuffix(line, "\r\n")
			if strings.HasPrefix(trimmed, "MSG ") {
				_ = bus.handleMSG(msgBR, strings.TrimPrefix(trimmed, "MSG "), false)
			} else if strings.HasPrefix(trimmed, "HMSG ") {
				_ = bus.handleMSG(msgBR, strings.TrimPrefix(trimmed, "HMSG "), true)
			}
		}

		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("FuzzRESPAndNATSLine exceeded time budget (%v) on len=%d", elapsed, len(data))
		}
	})
}
