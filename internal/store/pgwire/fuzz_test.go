package pgwire

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
	"testing"
	"time"
)

func FuzzPGWireDecode(f *testing.F) {
	// Valid 2-column RowDescription: count=2, col1="a" (OID 25), col2="b" (OID 20)
	validRowDesc := []byte{
		0, 2,
		'a', 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 25, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0,
		'b', 0, 0, 0, 0, 1, 0, 2, 0, 0, 0, 20, 0, 8, 0xff, 0xff, 0xff, 0xff, 0, 0,
	}
	seeds := [][]byte{
		[]byte("postgres://user:supersecretpw@localhost:5432/evoregistry?sslmode=verify-full&search_path=public"),
		[]byte("postgres://user:supersecretpw@localhost:5432/evoregistry?a=1;sslmode=disable"),
		[]byte("host=127.0.0.1 port=5432 user='my user' password='supersecretpw' dbname=evo sslmode=disable connect_timeout=5"),
		[]byte("host='unclosed password=supersecretpw"),
		[]byte("r=fuzzclientnonce123456+servernonce,s=c2FsdHNhbHRzYWx0c2FsdA==,i=4096"),
		[]byte("SERROR\x00C42601\x00Msyntax error\x00Ddetail\x00\x00"),
		[]byte("a\x00b\x00c\x00"),
		validRowDesc,
		[]byte{0, 2, 0, 0, 0, 2, 'h', 'i', 0xff, 0xff, 0xff, 0xff},
		[]byte(`\xdeadbeef`),
		[]byte("2026-12-20 12:34:56.789+00"),
		[]byte("INSERT 0 42"),
		[]byte{'D', 0x03, 0xff, 0xff, 0xff}, // Truncated ~64 MiB frame header (must NOT blindly allocate)
		[]byte{'R', 0xff, 0xff, 0xff, 0xff},
		[]byte{'R', 0x00, 0x00, 0x00, 0x03},
		[]byte{'R', 0x00, 0x00, 0x00, 0x00},
		[]byte("bad\x00search_path"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	oids := []uint32{16, 17, 20, 21, 23, 25, 700, 701, 1114, 1184}
	fallbackCols := []columnMeta{
		{name: "a", oid: 25},
		{name: "b", oid: 20},
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		start := time.Now()
		s := string(data)

		if _, err := ParseDSN(s); err != nil && strings.Contains(s, "supersecretpw") {
			if strings.Contains(err.Error(), "supersecretpw") {
				t.Fatalf("ParseDSN leaked password in error: %q", err.Error())
			}
		}
		_, _ = validateSearchPath(s)

		conn := &Conn{r: bufio.NewReader(bytes.NewReader(data))}
		for i := 0; i < 8; i++ {
			if _, _, err := conn.readFrameWithLimit(maxFrameBytes); err != nil {
				break
			}
		}

		_ = parsePGError(data)
		_ = parseCStrings(data)
		if cols, err := parseRowDescription(data); err == nil && len(cols) > 0 && len(cols) <= 64 {
			_, _ = parseDataRow(data, cols)
		}
		_, _ = parseDataRow(data, fallbackCols)
		if len(data) <= 512 {
			for _, oid := range oids {
				_, _ = decodeTextValue(s, oid)
			}
		}
		_ = parseAffectedRows(s)

		// Deterministic SCRAM client with bounded iterations in fuzz path
		if !hasHighSCRAMIter(s, 4096) {
			sc := &scramClient{password: "fuzzpass", clientNonce: "fuzzclientnonce123456"}
			_ = sc.clientFirstMessage()
			if _, err := sc.processServerFirst(s); err == nil {
				_ = sc.verifyServerFinal(s)
			}
		}

		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("FuzzPGWireDecode exceeded time budget (%v) on len=%d", elapsed, len(data))
		}
	})
}

func hasHighSCRAMIter(s string, limit int) bool {
	for _, part := range strings.Split(s, ",") {
		if strings.HasPrefix(part, "i=") {
			if n, err := strconv.Atoi(strings.TrimPrefix(part, "i=")); err == nil && n > limit {
				return true
			}
		}
	}
	return false
}
