package darwin

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
	"time"
)

func FuzzRESPDecode(f *testing.F) {
	seeds := [][]byte{
		[]byte("+OK\r\n"),
		[]byte("-ERR wrong type\r\n"),
		[]byte(":1\r\n"),
		[]byte(":+1\r\n"),
		[]byte(":-0\r\n"),
		[]byte("$-1\r\n"),
		[]byte("$+5\r\nhello\r\n"),
		[]byte("$5\r\nhello\r\n"),
		[]byte("$1048576\r\n"), // Truncated 1 MiB bulk frame (must NOT blindly allocate)
		[]byte("$999999999\r\n"),
		[]byte("*999999999\r\n"),
		[]byte("$-5\r\n"),
		[]byte(strings.Repeat("X", maxRESPLineBytes+16)),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128*1024 {
			return
		}
		start := time.Now()

		if line, err := readRESPLineBounded(bufio.NewReader(bytes.NewReader(data)), maxRESPLineBytes); err == nil && len(line) > maxRESPLineBytes {
			t.Fatalf("readRESPLineBounded returned len %d > %d", len(line), maxRESPLineBytes)
		}
		if val, err := readRESPValue(bufio.NewReader(bytes.NewReader(data))); err == nil {
			if val.kind != '+' && val.kind != ':' && val.kind != '$' {
				t.Fatalf("readRESPValue returned unexpected kind %q", val.kind)
			}
			if len(val.str) > maxRESPBulkBytes {
				t.Fatalf("readRESPValue returned bulk len %d > %d", len(val.str), maxRESPBulkBytes)
			}
		}

		sub := string(data)
		if len(sub) > 256 {
			sub = sub[:256]
		}
		_, _ = canonicalRedisNodeKey(sub)

		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("FuzzRESPDecode exceeded time budget (%v) on len=%d", elapsed, len(data))
		}
	})
}
