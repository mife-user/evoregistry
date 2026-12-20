package config

import (
	"strings"
	"testing"
	"time"
)

func FuzzParseYAML(f *testing.F) {
	seeds := []string{
		"mode: production\nserver:\n  addr: \"0.0.0.0:8080\"\n  enable_console: false\n",
		"items:\n  - name: a\n    tags: [x, y, z]\n  - {k: \"v\\n1\", n: 42}\n",
		"script: |\n  #!/usr/bin/env python3\n  # keep comment\n\tprint('tab')\n",
		"clip: |-\n  line1\n  line2\nkeep: |+\n  line1\n\n",
		"folded: >\n  one\n  two\nfolded_keep: >+\n  a\n  b\n\n",
		`quoted: "\x41\u0042\U00000043\n\t\"\\"`,
		`bad_esc: "\q"`,
		"dup: 1\ndup: 2\n",
		strings.Repeat("[", 100) + strings.Repeat("]", 100),
		strings.Repeat("{a: ", 100) + "1" + strings.Repeat("}", 100),
		"\xef\xbb\xbf# comment\r\nkey: ${EVOREGISTRY_FUZZ_VAR:-default}\r\n",
		"single: 'it''s ok'\n",
		"flow: [{a: 1}, {a: 2}, [true, false, null]]\n",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 64*1024 {
			return
		}
		start := time.Now()
		v, err := ParseYAML(input)
		if err == nil {
			_ = ExpandEnvVars(v)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("FuzzParseYAML exceeded time budget (%v) on len=%d", elapsed, len(input))
		}
	})
}
