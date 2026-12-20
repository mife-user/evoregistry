package hash

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
	"time"
	"unicode/utf8"
)

func FuzzCanonicalJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`0`),
		[]byte(`-0`),
		[]byte(`1e20`),
		[]byte(`1e-7`),
		[]byte(`{"z":1,"a":2,"\uD83D\uDE00":3,"<>": "&"}`),
		[]byte(`{"bad":"\uD800"}`),
		[]byte(`{"a":1,"a":2}`),
		[]byte(`[1,2,{"b":[true,false,null,0.5]}]`),
		[]byte{0xff, 0xfe, '"', 'a', '"'},
		[]byte(`{"a":1} trailing`),
		[]byte(`1e9999999`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		start := time.Now()

		_ = validateStrictJSONTokens(data)
		_, _ = CanonicalJSON(json.RawMessage(data))

		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err == nil {
			if err := dec.Decode(&struct{}{}); err == io.EOF {
				if out1, err := CanonicalJSON(v); err == nil {
					if !utf8.Valid(out1) {
						t.Fatalf("CanonicalJSON emitted invalid UTF-8: %q", out1)
					}
					if err := validateStrictJSONTokens(out1); err != nil {
						t.Fatalf("CanonicalJSON emitted non-strict JSON: %v (%q)", err, out1)
					}
					dec2 := json.NewDecoder(bytes.NewReader(out1))
					dec2.UseNumber()
					var v2 any
					if err := dec2.Decode(&v2); err != nil {
						t.Fatalf("CanonicalJSON output failed to re-decode: %v (%q)", err, out1)
					}
					if err := dec2.Decode(&struct{}{}); err != io.EOF {
						t.Fatalf("CanonicalJSON output had trailing data: %q", out1)
					}
					out2, err := CanonicalJSON(v2)
					if err != nil {
						t.Fatalf("CanonicalJSON second pass failed: %v (%q)", err, out1)
					}
					if !bytes.Equal(out1, out2) {
						t.Fatalf("CanonicalJSON not idempotent:\nfirst:  %q\nsecond: %q", out1, out2)
					}
				}
			}
		}

		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("FuzzCanonicalJSON exceeded time budget (%v) on len=%d", elapsed, len(data))
		}
	})
}

func TestH404CanonicalJSONDiamondDAGLinear(t *testing.T) {
	// Diamond DAG of depth 64: without memoization validateCanonicalInput would do 2^64 visits.
	node := map[string]any{"leaf": 1}
	for i := 0; i < 64; i++ {
		node = map[string]any{"a": node, "b": node}
	}
	start := time.Now()
	_, err := CanonicalJSON(node)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("validateCanonicalInput took too long on diamond DAG (%v); expected memoized O(V+E)", elapsed)
	}
	// Error or completion is fine; the key invariant is bounded linear validation time.
	_ = err
}
