package pgwire

import (
	"bufio"
	"bytes"
	"testing"
	"time"
)

func FuzzPGWireDecode(f *testing.F) {
	seeds := [][]byte{
		[]byte("postgres://user:pass@localhost:5432/evoregistry?sslmode=verify-full&search_path=public"),
		[]byte("host=127.0.0.1 port=5432 user='my user' password='p\\'w' dbname=evo sslmode=disable connect_timeout=5"),
		[]byte("host='unclosed"),
		[]byte("r=clientnonce+servernonce,s=c2FsdHNhbHRzYWx0c2FsdA==,i=4096"),
		[]byte("SERROR\x00C42601\x00Msyntax error\x00Ddetail\x00\x00"),
		[]byte("a\x00b\x00c\x00"),
		[]byte{0, 2, 'a', 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 25, 0xff, 0xff, 0, 0, 0, 0, 0, 0},
		[]byte{0, 2, 0, 0, 0, 2, 'h', 'i', 0xff, 0xff, 0xff, 0xff},
		[]byte(`\xdeadbeef`),
		[]byte("2026-12-20 12:34:56.789+00"),
		[]byte("INSERT 0 42"),
		[]byte{'R', 0xff, 0xff, 0xff, 0xff},
		[]byte{'R', 0x00, 0x00, 0x00, 0x03},
		[]byte{'R', 0x00, 0x00, 0x00, 0x00},
		[]byte("bad\x00search_path"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	oids := []uint32{16, 17, 20, 23, 25, 701, 1114, 1184}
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

		_, _ = ParseDSN(s)
		_, _ = validateSearchPath(s)

		conn := &Conn{r: bufio.NewReader(bytes.NewReader(data))}
		for i := 0; i < 8; i++ {
			if _, _, err := conn.readFrameWithLimit(65536); err != nil {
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

		if sc, err := newSCRAMClient("fuzzpass"); err == nil {
			_ = sc.clientFirstMessage()
			_, _ = sc.processServerFirst(s)
			_ = sc.verifyServerFinal(s)
		}

		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("FuzzPGWireDecode exceeded time budget (%v) on len=%d", elapsed, len(data))
		}
	})
}
