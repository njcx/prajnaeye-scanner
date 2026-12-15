// Package scanner implements the authorized web security scanning mode:
// scope enforcement, recorded HTTP requests, evidence-chained findings,
// and the scan orchestration that wires them into an agent.
package scanner

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// Scope is the authorization boundary of a single scan.
//
// Entries come from a comma-separated spec such as:
//
//	example.com, *.example.com, 10.0.0.0/8, 127.0.0.1:8080
//
// Semantics:
//   - a bare domain matches only that exact hostname
//   - "*.example.com" matches subdomains of any depth, not the bare domain
//   - an IP or CIDR entry also authorizes private/loopback space that is
//     explicitly declared (required for local lab targets)
//   - ports: empty means any port; once declared, only those ports pass
//     (80/443 are NOT implicitly allowed in strict mode)
type Scope struct {
	exact    map[string]bool
	suffixes []string
	prefixes []netip.Prefix
	ports    []int
}

// ParseScope parses a comma-separated scope specification.
func ParseScope(spec string) (*Scope, error) {
	s := &Scope{exact: map[string]bool{}}
	for _, raw := range strings.Split(spec, ",") {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.ContainsAny(entry, "%@\\ ") {
			return nil, fmt.Errorf("invalid scope entry %q", raw)
		}

		host, portStr, hasPort := splitLastPort(entry)
		var port int
		if hasPort {
			p, err := parsePort(portStr)
			if err != nil {
				return nil, fmt.Errorf("invalid scope entry %q: %w", raw, err)
			}
			port = p
		}

		if ip, err := netip.ParseAddr(host); err == nil {
			ip = ip.Unmap()
			s.prefixes = append(s.prefixes, netip.PrefixFrom(ip, ip.BitLen()))
			if hasPort {
				s.ports = append(s.ports, port)
			}
			continue
		}
		if strings.Contains(entry, "/") {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid scope entry %q: %w", raw, err)
			}
			if hasPort {
				return nil, fmt.Errorf("invalid scope entry %q: port suffix is not supported on CIDR ranges", raw)
			}
			s.prefixes = append(s.prefixes, p)
			continue
		}

		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if strings.HasPrefix(host, "*.") {
			base := strings.TrimPrefix(host, "*.")
			if !validScopeHost(base) {
				return nil, fmt.Errorf("invalid scope entry %q", raw)
			}
			s.suffixes = append(s.suffixes, "."+base)
			continue
		}
		if !validScopeHost(host) {
			return nil, fmt.Errorf("invalid scope entry %q", raw)
		}
		if hasPort {
			return nil, fmt.Errorf("invalid scope entry %q: port suffix is only supported on single IPs (declare multiple entries instead)", raw)
		}
		s.exact[host] = true
	}
	if len(s.exact) == 0 && len(s.suffixes) == 0 && len(s.prefixes) == 0 {
		return nil, fmt.Errorf("empty scope: specify at least one host, wildcard, IP or CIDR")
	}
	return s, nil
}

// HostAllowed reports whether hostname is authorized.
func (s *Scope) HostAllowed(hostname string) bool {
	h := strings.ToLower(strings.TrimSuffix(hostname, "."))
	if h == "" {
		return false
	}
	if s.exact[h] {
		return true
	}
	for _, suf := range s.suffixes {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

// AddrAllowed reports whether an explicitly declared IP is authorized
// (private/loopback space is allowed only when declared).
func (s *Scope) AddrAllowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range s.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// PortAllowed reports whether the port is authorized. An empty port set
// means any port is allowed.
func (s *Scope) PortAllowed(port int) bool {
	if len(s.ports) == 0 {
		return true
	}
	for _, p := range s.ports {
		if p == port {
			return true
		}
	}
	return false
}

// ValidateURL checks a request URL against the scope.
func (s *Scope) ValidateURL(u *url.URL) error {
	if u == nil {
		return fmt.Errorf("nil URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Hostname() == "" || strings.Contains(u.Hostname(), "%") {
		return fmt.Errorf("expected an http(s) URL without credentials")
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if !s.AddrAllowed(ip) {
			return fmt.Errorf("address %s is outside the authorized scope (%s)", host, s.Summary())
		}
	} else if !s.HostAllowed(host) {
		return fmt.Errorf("host %q is outside the authorized scope (%s)", host, s.Summary())
	}
	if p := u.Port(); p != "" {
		port, err := parsePort(p)
		if err != nil {
			return fmt.Errorf("invalid port %q", p)
		}
		if !s.PortAllowed(port) {
			return fmt.Errorf("port %d is outside the authorized scope (%s)", port, s.Summary())
		}
	}
	return nil
}

// Summary renders the scope for prompts and error messages.
func (s *Scope) Summary() string {
	var parts []string
	for h := range s.exact {
		parts = append(parts, h)
	}
	parts = append(parts, s.suffixes...)
	for _, p := range s.prefixes {
		parts = append(parts, p.String())
	}
	if len(s.ports) > 0 {
		ports := make([]string, len(s.ports))
		for i, p := range s.ports {
			ports[i] = fmt.Sprintf("%d", p)
		}
		parts = append(parts, "ports: "+strings.Join(ports, ","))
	}
	if len(parts) == 0 {
		return "(empty)"
	}
	return strings.Join(parts, ", ")
}

func splitLastPort(entry string) (host, port string, ok bool) {
	// Only strip a port when the entry is an IP literal form (IPv4 or
	// bracketed IPv6); hostnames with ports are rejected for clarity.
	if strings.HasPrefix(entry, "[") {
		end := strings.Index(entry, "]")
		if end < 0 {
			return entry, "", false
		}
		rest := entry[end+1:]
		if strings.HasPrefix(rest, ":") && len(rest) > 1 {
			return entry[:end+1], rest[1:], true
		}
		return entry, "", false
	}
	if strings.Count(entry, ":") == 1 {
		if i := strings.LastIndex(entry, ":"); i > 0 && i < len(entry)-1 {
			host, port := entry[:i], entry[i+1:]
			if _, err := netip.ParseAddr(host); err == nil {
				return host, port, true
			}
		}
	}
	return entry, "", false
}

func parsePort(s string) (int, error) {
	var p int
	if _, err := fmt.Sscanf(s, "%d", &p); err != nil || p < 1 || p > 65535 || fmt.Sprint(p) != s {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

func validScopeHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}
