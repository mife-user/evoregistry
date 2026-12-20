package egress

import (
	"testing"
	"time"
)

func FuzzEgressParse(f *testing.F) {
	seeds := [][2]string{
		{"https://api.example.com/v1/items?token=secret&q=1", `^https://api\.example\.com/.*`},
		{"https://127.0.0.1/admin", `^https://.*`},
		{"https://169.254.169.254/latest/meta-data/", `^https://.*`},
		{"https://100.64.0.1/internal", `^https://.*`},
		{"https://[::ffff:127.0.0.1]:8443/x", `^https://.*`},
		{"https://[64:ff9b::169.254.169.254]/x", `^https://.*`},
		{"api.a.com:443", `^https://(api\.a\.com|api\.b\.com:8443)/.*`},
		{"https://user:pass@api.example.com/v1", `^https://((unclosed`},
		{"[::1]:8080", `[invalid`},
		{"", ""},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}

	f.Fuzz(func(t *testing.T, rawURL string, allowPattern string) {
		if len(rawURL) > 8192 || len(allowPattern) > 8192 {
			return
		}
		start := time.Now()

		// Fail-closed invariant: empty allowlist must always deny
		if err := ValidateEgressURL(rawURL, nil); err == nil {
			t.Fatalf("ValidateEgressURL allowed %q with nil allowlist", rawURL)
		}
		if err := ValidateConnectAuthority(rawURL, nil); err == nil {
			t.Fatalf("ValidateConnectAuthority allowed %q with nil allowlist", rawURL)
		}

		allow := []string{allowPattern}
		_ = ValidateEgressURL(rawURL, allow)
		_ = ValidateConnectAuthority(rawURL, allow)
		_, _, _ = splitHostPortDefault443(rawURL)
		_, _ = extractHTTPSAuthorityPattern(allowPattern)
		_ = splitAuthorityBranches(allowPattern)
		_ = redactURLQuery(rawURL)

		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("FuzzEgressParse exceeded time budget (%v) on lens=%d,%d", elapsed, len(rawURL), len(allowPattern))
		}
	})
}
