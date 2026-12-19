package netsec

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestIsDisallowedAddr(t *testing.T) {
	blocked := []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.0.0.1",
		"100.64.0.1",
		"100.127.255.254",
		"127.0.0.1",
		"127.255.255.1",
		"169.254.169.254",
		"172.16.0.1",
		"172.31.255.255",
		"192.0.2.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::127.0.0.1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.5",
		"::ffff:100.64.0.1",
		"64:ff9b::169.254.169.254",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::10.0.0.1",
		"2001:db8::1",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"ff02::1",
	}
	for _, s := range blocked {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %q failed: %v", s, err)
		}
		if !IsDisallowedAddr(addr) {
			t.Errorf("expected %s to be disallowed", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"100.63.255.254",
		"100.128.0.1",
		"172.32.0.1",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range allowed {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %q failed: %v", s, err)
		}
		if IsDisallowedAddr(addr) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
}

func TestValidateHost(t *testing.T) {
	if err := ValidateHost("localhost", false); !errors.Is(err, ErrDisallowedAddress) {
		t.Fatalf("expected localhost blocked, got %v", err)
	}
	if err := ValidateHost("api.localhost.", false); !errors.Is(err, ErrDisallowedAddress) {
		t.Fatalf("expected *.localhost blocked, got %v", err)
	}
	if err := ValidateHost("[::ffff:127.0.0.1]", false); !errors.Is(err, ErrDisallowedAddress) {
		t.Fatalf("expected mapped loopback blocked, got %v", err)
	}
	if err := ValidateHost("127.0.0.1", true); err != nil {
		t.Fatalf("expected allowPrivate=true to pass, got %v", err)
	}
	if err := ValidateHost("api.example.com", false); err != nil {
		t.Fatalf("expected public domain allowed, got %v", err)
	}
}

func TestNewSafeDialContextBlocksDNSRebinding(t *testing.T) {
	// 混合 DNS 返回（公网 + 元数据）必须全部拒绝
	lookupCalls := 0
	dial := NewSafeDialContextWithLookup(&net.Dialer{}, false, false, func(_ context.Context, host string) ([]net.IPAddr, error) {
		lookupCalls++
		return []net.IPAddr{
			{IP: net.ParseIP("93.184.216.34")},
			{IP: net.ParseIP("169.254.169.254")},
		}, nil
	})
	_, err := dial(context.Background(), "tcp", "rebind.example:443")
	if !errors.Is(err, ErrDisallowedAddress) {
		t.Fatalf("expected mixed DNS response blocked, got %v", err)
	}
	if lookupCalls != 1 {
		t.Fatalf("expected single DNS lookup, got %d", lookupCalls)
	}

	// 仅阻断链路本地模式应放行回环但阻断 NAT64 元数据地址
	dialLinkLocal := NewSafeDialContextWithLookup(&net.Dialer{}, true, true, func(_ context.Context, host string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("64:ff9b::169.254.169.254")},
		}, nil
	})
	_, err = dialLinkLocal(context.Background(), "tcp", "meta.example:80")
	if !errors.Is(err, ErrDisallowedAddress) {
		t.Fatalf("expected NAT64 link-local blocked, got %v", err)
	}
}

func TestIsDisallowedAddrZoneAndTransitionPrefixes(t *testing.T) {
	blocked := []string{
		"64:ff9b::169.254.169.254%eth0",
		"64:ff9b:1::10.0.0.1%eth0",
		"::127.0.0.1%eth0",
		"100::1%eth0",
		"2001:db8::1%eth0",
		"fe80::1%eth0",
		"::1%lo0",
		"2002:a9fe:a9fe::1",
		"2001::1",
		"::ffff:0:127.0.0.1",
		"fec0::1",
		"3fff::1",
	}
	for _, s := range blocked {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %q failed: %v", s, err)
		}
		if !IsDisallowedAddr(addr) {
			t.Errorf("expected %s to be disallowed", s)
		}
	}

	if err := ValidateHost("[64:ff9b::169.254.169.254%eth0]", false); !errors.Is(err, ErrDisallowedAddress) {
		t.Fatalf("expected zoned NAT64 host blocked, got %v", err)
	}
	if err := ValidateHost("localhost..", false); !errors.Is(err, ErrDisallowedAddress) {
		t.Fatalf("expected localhost.. blocked, got %v", err)
	}
}

func TestIsLinkLocalOrUnspecifiedIPAndAllowLoopback(t *testing.T) {
	blocked := []string{
		"169.254.169.254",
		"100.100.100.200",
		"fd00:ec2::254",
		"fe80::1",
		"0.0.0.0",
		"::169.254.169.254",
		"::ffff:0:169.254.169.254",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::10.0.0.1",
		"2002:a9fe:a9fe::",
		"2001::1",
	}
	for _, s := range blocked {
		if !IsLinkLocalOrUnspecifiedIP(net.ParseIP(s)) {
			t.Errorf("expected %s blocked by IsLinkLocalOrUnspecifiedIP", s)
		}
	}
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.10", "::1"} {
		if IsLinkLocalOrUnspecifiedIP(net.ParseIP(s)) {
			t.Errorf("expected %s allowed by IsLinkLocalOrUnspecifiedIP", s)
		}
	}

	// 验证 allowPrivate=true, blockLinkLocal=true 不会以 ErrDisallowedAddress 拦截回环地址
	dial := NewSafeDialContextWithLookup(&net.Dialer{Timeout: 50 * time.Millisecond}, true, true, nil)
	conn, err := dial(context.Background(), "tcp", "127.0.0.1:1")
	if err == nil {
		_ = conn.Close()
	} else if errors.Is(err, ErrDisallowedAddress) {
		t.Fatalf("expected loopback dial not blocked by SSRF guard when allowPrivate=true, blockLinkLocal=true, got %v", err)
	}
	// 验证同一组合下 NAT64 元数据地址仍被 ErrDisallowedAddress 拦截
	_, err = dial(context.Background(), "tcp", "[64:ff9b::169.254.169.254]:80")
	if !errors.Is(err, ErrDisallowedAddress) {
		t.Fatalf("expected NAT64 metadata blocked when allowPrivate=true, blockLinkLocal=true, got %v", err)
	}
}
