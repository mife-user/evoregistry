package egress

import (
	"strings"
	"testing"
	"time"

	"github.com/evoregistry/evoregistry/internal/netsec"
)

func FuzzEgressParse(f *testing.F) {
	seeds := [][2]string{
		{"https://api.example.com/v1/items?token=secret&q=1", `^https://api\.example\.com/.*`},
		{"https://api.example.com/v1?a=1;token=secret", `^https://api\.example\.com/.*`},
		{"https://127.0.0.1/admin", `^https://.*`},
		{"https://169.254.169.254/latest/meta-data/", `^https://.*`},
		{"https://100.64.0.1/internal", `^https://.*`},
		{"https://[::ffff:127.0.0.1]:8443/x", `^https://.*`},
		{"https://[64:ff9b::169.254.169.254]/x", `^https://.*`},
		{"api.a.com:443", `^https://(api\.a\.com|api\.b\.com:8443)/.*`},
		{"https://user:pass@api.example.com/v1", `^https://((unclosed`},
		{"[::1]:8080", `[invalid`},
		{"[example.com:8443]", `^https://.*`},
		{strings.Repeat("(", 2000) + strings.Repeat(")", 2000), strings.Repeat("(", 2000) + strings.Repeat(")", 2000)},
		{"", ""},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}

	ssrfHosts := []string{"127.0.0.1", "169.254.169.254", "100.64.0.1", "::ffff:127.0.0.1", "64:ff9b::169.254.169.254"}
	for _, h := range ssrfHosts {
		if err := netsec.ValidateHostWithOptions(h, false, true); err == nil {
			f.Fatalf("netsec failed to block SSRF host %q", h)
		}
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
		_ = netsec.ValidateHostWithOptions(rawURL, false, true)

		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("FuzzEgressParse exceeded time budget (%v) on lens=%d,%d", elapsed, len(rawURL), len(allowPattern))
		}
	})
}

func TestH404EgressBracketHostSemicolonRedactAndParensLinear(t *testing.T) {
	for _, bad := range []string{"[example.com:8443]", "[::1]:8080][x]", "[[127.0.0.1]]", "[127.0.0.1]", "foo[bar]"} {
		if h, p, err := splitHostPortDefault443(bad); err == nil {
			t.Errorf("expected splitHostPortDefault443(%q) rejected, got host=%q port=%q", bad, h, p)
		}
	}
	if h, p, err := splitHostPortDefault443("[2001:db8::1]"); err != nil || h != "2001:db8::1" || p != "443" {
		t.Fatalf("expected valid bracketed IPv6 accepted, got h=%q p=%q err=%v", h, p, err)
	}

	redacted := redactURLQuery("https://api.example.com/v1?a=1;token=supersecretvalue")
	if strings.Contains(redacted, "supersecretvalue") {
		t.Fatalf("expected semicolon query secret redacted, got %q", redacted)
	}

	start := time.Now()
	_ = splitAuthorityBranches(strings.Repeat("(", 4000) + strings.Repeat(")", 4000))
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("splitAuthorityBranches took too long (%v); expected O(N)", elapsed)
	}
}
