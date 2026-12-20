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
		[]byte("$-1\r\n"),
		[]byte("$5\r\nhello\r\n"),
		[]byte("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n"),
		[]byte(strings.Repeat("*1\r\n", 100) + "+OK\r\n"),
		[]byte("$999999999\r\n"),
		[]byte("*999999999\r\n"),
		[]byte("$-5\r\n"),
		[]byte("*-5\r\n"),
		[]byte(strings.Repeat("X", 5000)),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		start := time.Now()

		const maxLine = 4096
		if line, err := readRESPLineBounded(bufio.NewReader(bytes.NewReader(data)), maxLine); err == nil && len(line) > maxLine {
			t.Fatalf("readRESPLineBounded returned len %d > %d", len(line), maxLine)
		}
		_, _ = readRESPValue(bufio.NewReader(bytes.NewReader(data)))

		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("FuzzRESPDecode exceeded time budget (%v) on len=%d", elapsed, len(data))
		}
	})
}
