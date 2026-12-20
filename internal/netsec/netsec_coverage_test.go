package netsec

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

func TestNetsecAllAddressClassesAndOptionsCoverage(t *testing.T) {
	disallowed := []string{
		"0.0.0.0",
		"10.0.0.1",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"192.0.2.1",
		"192.168.1.1",
		"198.18.0.1",
		"224.0.0.1",
		"240.0.0.1",
		"::",
		"::1",
		"::ffff:127.0.0.1",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::1",
		"2001:db8::1",
		"2002:7f00:1::1",
		"fc00::1",
		"fe80::1",
		"ff02::1",
		"100.100.100.200",
		"fd00:ec2::254",
	}
	for _, s := range disallowed {
		addr := netip.MustParseAddr(s)
		if !IsDisallowedAddr(addr) {
			t.Errorf("expected IsDisallowedAddr(%s) = true", s)
		}
		if !IsDisallowedIP(net.ParseIP(s)) {
			t.Errorf("expected IsDisallowedIP(%s) = true", s)
		}
	}
	if !IsDisallowedAddr(netip.Addr{}) || !IsDisallowedIP(nil) || !IsDisallowedIP(net.IP{1, 2}) {
		t.Error("expected invalid/nil IPs disallowed")
	}
	if IsDisallowedAddr(netip.MustParseAddr("93.184.216.34")) {
		t.Error("expected public IP 93.184.216.34 allowed")
	}

	// IsLinkLocalOrUnspecifiedIP
	for _, s := range []string{"0.0.0.0", "169.254.169.254", "100.100.100.200", "fd00:ec2::254", "fe80::1", "224.0.0.1", "2002::1", "2001::1", "64:ff9b:1::1"} {
		if !IsLinkLocalOrUnspecifiedIP(net.ParseIP(s)) {
			t.Errorf("expected IsLinkLocalOrUnspecifiedIP(%s) = true", s)
		}
	}
	if !IsLinkLocalOrUnspecifiedIP(nil) || !IsLinkLocalOrUnspecifiedIP(net.IP{1, 2}) {
		t.Error("expected nil/short IP blocked as link-local/unspecified")
	}
	if IsLinkLocalOrUnspecifiedIP(net.ParseIP("93.184.216.34")) {
		t.Error("expected public IP not link-local")
	}

	// ValidateHostWithOptions matrix
	if err := ValidateHostWithOptions("", false, true); err == nil {
		t.Error("expected empty host rejected")
	}
	if err := ValidateHostWithOptions("127.0.0.1", false, true); err == nil {
		t.Error("expected loopback rejected when allowPrivate=false")
	}
	if err := ValidateHostWithOptions("127.0.0.1", true, true); err != nil {
		t.Errorf("expected loopback allowed when allowPrivate=true: %v", err)
	}
	if err := ValidateHostWithOptions("169.254.169.254", true, true); err == nil {
		t.Error("expected metadata IP rejected when blockLinkLocal=true")
	}
	if err := ValidateHostWithOptions("169.254.169.254", true, false); err != nil {
		t.Errorf("expected link-local allowed when allowPrivate=true & blockLinkLocal=false: %v", err)
	}
	if err := ValidateHostWithOptions("localhost", false, true); err == nil {
		t.Error("expected localhost rejected when allowPrivate=false")
	}
	if err := ValidateHostWithOptions("api.example.com", false, true); err != nil {
		t.Errorf("expected public host allowed: %v", err)
	}

	// NewSafeDialContext blocks loopback & metadata without dialing
	dialStrict := NewSafeDialContext(nil, false)
	if _, err := dialStrict(context.Background(), "tcp", "127.0.0.1:80"); err == nil {
		t.Error("expected NewSafeDialContext to reject loopback")
	}
	if _, err := dialStrict(context.Background(), "tcp", "bad-addr-no-port"); err == nil {
		t.Error("expected NewSafeDialContext to reject malformed addr")
	}
	dialLL := NewSafeDialContextWithLookup(nil, true, true, nil)
	if _, err := dialLL(context.Background(), "tcp", "169.254.169.254:80"); err == nil {
		t.Error("expected link-local metadata IP blocked")
	}
}
