package netsec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var (
	// ErrDisallowedAddress 表示目标地址命中零信任 SSRF 黑名单。
	ErrDisallowedAddress = errors.New("ssrf guard: disallowed target address")

	// 阻断的非公网、保留、CGNAT、文档、NAT64 与废弃 IPv4-compatible IPv6 网段。
	disallowedPrefixes = mustParsePrefixes(
		// IPv4
		"0.0.0.0/8",       // RFC 1122 "this network"
		"10.0.0.0/8",      // RFC 1918 私网
		"100.64.0.0/10",   // RFC 6598 CGNAT
		"127.0.0.0/8",     // RFC 1122 回环
		"169.254.0.0/16",  // RFC 3927 链路本地 / 云元数据
		"172.16.0.0/12",   // RFC 1918 私网
		"192.0.0.0/24",    // IETF 协议保留
		"192.0.2.0/24",    // TEST-NET-1
		"192.168.0.0/16",  // RFC 1918 私网
		"198.18.0.0/15",   // 基准测试网段
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"224.0.0.0/4",     // 组播
		"240.0.0.0/4",     // 保留地址 & 广播

		// IPv6
		"::/128",        // 未指定
		"::1/128",       // 回环
		"::/96",         // 废弃 IPv4-compatible IPv6
		"64:ff9b::/96",  // RFC 6052 NAT64 well-known prefix
		"64:ff9b:1::/48", // RFC 8215 NAT64 local-use prefix
		"100::/64",      // RFC 6666 discard-only
		"2001:db8::/32", // RFC 3849 文档网段
		"fc00::/7",      // RFC 4193 ULA 私网
		"fe80::/10",     // 链路本地
		"ff00::/8",      // 组播
	)
)

func mustParsePrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsDisallowedAddr 判断 netip.Addr 是否属于被零信任 SSRF 守卫阻断的地址。
// 会先调用 Unmap() 剥离 IPv4-mapped IPv6（如 ::ffff:127.0.0.1）以统一按 IPv4 规则检查。
func IsDisallowedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	for _, p := range disallowedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// IsDisallowedIP 判断 net.IP 是否属于被零信任 SSRF 守卫阻断的地址。
func IsDisallowedIP(ip net.IP) bool {
	if len(ip) == 0 {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsDisallowedAddr(addr)
}

// IsLinkLocalOrUnspecifiedIP 仅判定链路本地、未指定或组播地址（含 IPv4-mapped IPv6 与 NAT64 映射的链路本地地址）。
func IsLinkLocalOrUnspecifiedIP(ip net.IP) bool {
	if len(ip) == 0 {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	a := addr.Unmap()
	if a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified() || a.IsMulticast() {
		return true
	}
	// 检查 NAT64 前缀是否嵌入了链路本地或未指定 IPv4
	if a.Is6() && (netip.MustParsePrefix("64:ff9b::/96").Contains(a) || netip.MustParsePrefix("64:ff9b:1::/48").Contains(a)) {
		b := a.As16()
		embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		return embedded.IsLinkLocalUnicast() || embedded.IsLinkLocalMulticast() || embedded.IsUnspecified() || embedded.IsMulticast()
	}
	return false
}

// ValidateHost 校验目标主机名或 IP 字面量（不包含端口）。
// 当 allowPrivate 为 false 时，拒绝 localhost、*.localhost 及任意命中黑名单的 IP 字面量。
func ValidateHost(host string, allowPrivate bool) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return errors.New("missing target host")
	}
	// 去除方括号包裹的 IPv6 字面量
	unbracketed := strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if allowPrivate {
		return nil
	}
	lower := strings.ToLower(strings.TrimSuffix(unbracketed, "."))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return fmt.Errorf("%w: host %q", ErrDisallowedAddress, host)
	}
	if addr, err := netip.ParseAddr(unbracketed); err == nil {
		if IsDisallowedAddr(addr) {
			return fmt.Errorf("%w: ip %s", ErrDisallowedAddress, addr.String())
		}
	}
	return nil
}

// LookupFunc 是可注入的 DNS 解析函数，便于离线单元测试模拟 DNS Rebinding 与双栈响应。
type LookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

// NewSafeDialContext 返回一次解析并绑定已校验 IP 的安全 DialContext 函数（防止 DNS Rebinding TOCTOU）。
func NewSafeDialContext(base *net.Dialer, allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return NewSafeDialContextWithLookup(base, allowPrivate, false, nil)
}

// NewSafeDialContextWithLookup 支持显式控制 blockPrivate / blockLinkLocal 及注入 DNS 解析函数。
func NewSafeDialContextWithLookup(base *net.Dialer, allowPrivate, blockLinkLocalOnly bool, lookup LookupFunc) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{}
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if allowPrivate && !blockLinkLocalOnly {
			return base.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		unbracketed := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")

		checkIP := func(ip net.IP) error {
			if !allowPrivate && IsDisallowedIP(ip) {
				return fmt.Errorf("%w: host %q resolved to %s", ErrDisallowedAddress, host, ip.String())
			}
			if blockLinkLocalOnly && IsLinkLocalOrUnspecifiedIP(ip) {
				return fmt.Errorf("%w: host %q resolved to link-local/unspecified %s", ErrDisallowedAddress, host, ip.String())
			}
			return nil
		}

		if !allowPrivate {
			lower := strings.ToLower(strings.TrimSuffix(unbracketed, "."))
			if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
				return nil, fmt.Errorf("%w: host %q", ErrDisallowedAddress, host)
			}
		}

		// 若本身是 IP 字面量，直接校验后拨号
		if parsed, err := netip.ParseAddr(unbracketed); err == nil {
			ip := net.IP(parsed.AsSlice())
			if err := checkIP(ip); err != nil {
				return nil, err
			}
			return base.DialContext(ctx, network, net.JoinHostPort(parsed.String(), port))
		}

		ips, err := lookup(ctx, unbracketed)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("ssrf guard: host %q resolved to no addresses", host)
		}
		// 全部解析结果均须通过检查，防止混合记录（公网 + 169.254.169.254）绕过
		for _, ipAddr := range ips {
			if err := checkIP(ipAddr.IP); err != nil {
				return nil, err
			}
		}
		var lastErr error
		for _, ipAddr := range ips {
			targetHost := ipAddr.IP.String()
			if ipAddr.Zone != "" {
				targetHost = targetHost + "%" + ipAddr.Zone
			}
			conn, err := base.DialContext(ctx, network, net.JoinHostPort(targetHost, port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}
