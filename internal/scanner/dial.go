package scanner

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// blockedScopeNetworks are special-purpose ranges never authorized unless
// explicitly declared in the scope (mirrors web_fetch's block list).
var blockedScopeNetworks = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 2001::/23 2001:db8::/32 2002::/16 3fff::/20") {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

var globalV6Space = netip.MustParsePrefix("2000::/3")

// ipAllowed reports whether dialing ip is permitted: public unicast space
// (excluding special ranges) plus any address explicitly declared in scope.
func (s *Scope) ipAllowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	if s.AddrAllowed(ip) {
		return true
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || (ip.Is6() && !globalV6Space.Contains(ip)) {
		return false
	}
	for _, p := range blockedScopeNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// dialContext resolves and validates every candidate address before
// dialing, pinning the connection to the first allowed IP. This closes the
// DNS-rebinding window: the validated IP is the one actually dialed.
func (s *Scope) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if ip, e := netip.ParseAddr(host); e == nil {
		ips = []netip.Addr{ip}
	} else {
		// Resolve an absolute DNS name, never a resolver search-domain candidate.
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".")
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses found")
	}
	allowed := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if s.ipAllowed(ip) {
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("resolved addresses are outside the authorized scope (%s)", s.Summary())
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	for _, ip := range allowed {
		var c net.Conn
		c, err = d.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, err
}
