package scanner

import (
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func mustParseScope(t *testing.T, spec string) *Scope {
	t.Helper()
	s, err := ParseScope(spec)
	if err != nil {
		t.Fatalf("ParseScope(%q): %v", spec, err)
	}
	return s
}

func TestParseScopeValid(t *testing.T) {
	cases := []struct {
		spec  string
		exact int
		suf   int
		pfx   int
		ports int
	}{
		{"example.com", 1, 0, 0, 0},
		{"example.com, *.example.com", 1, 1, 0, 0},
		{"10.0.0.0/8", 0, 0, 1, 0},
		{"127.0.0.1:8080", 0, 0, 1, 1},
		{" EXAMPLE.COM , ", 1, 0, 0, 0},
		{"example.com.", 1, 0, 0, 0},
	}
	for _, c := range cases {
		s, err := ParseScope(c.spec)
		if err != nil {
			t.Fatalf("ParseScope(%q): %v", c.spec, err)
		}
		if len(s.exact) != c.exact || len(s.suffixes) != c.suf || len(s.prefixes) != c.pfx || len(s.ports) != c.ports {
			t.Errorf("ParseScope(%q) = exact:%d suf:%d pfx:%d ports:%d, want %d/%d/%d/%d",
				c.spec, len(s.exact), len(s.suffixes), len(s.prefixes), len(s.ports), c.exact, c.suf, c.pfx, c.ports)
		}
	}
}

func TestParseScopeInvalid(t *testing.T) {
	for _, spec := range []string{
		"",
		"   ",
		"example.com:8080",        // port on a hostname
		"10.0.0.0/8:80",           // port on CIDR
		"*.example.com:80",        // port on wildcard
		"bad_host",                // underscore
		"http://example.com",      // scheme
		"user@example.com",        // userinfo
		"10.0.0.0:99999",          // bad port
	} {
		if _, err := ParseScope(spec); err == nil {
			t.Errorf("ParseScope(%q) should fail", spec)
		}
	}
}

func TestHostAllowed(t *testing.T) {
	s := mustParseScope(t, "example.com, *.example.com")
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"EXAMPLE.com", true},
		{"example.com.", true},
		{"www.example.com", true},
		{"a.b.example.com", true},
		{"notexample.com", false},
		{"evil.com", false},
		{"", false},
	}
	for _, c := range cases {
		if got := s.HostAllowed(c.host); got != c.want {
			t.Errorf("HostAllowed(%q) = %v, want %v", c.host, got, c.want)
		}
	}

	bare := mustParseScope(t, "example.com")
	if bare.HostAllowed("www.example.com") {
		t.Error("bare domain should not match subdomains")
	}
}

func TestAddrAllowed(t *testing.T) {
	s := mustParseScope(t, "10.0.0.0/8, 127.0.0.1")
	if !s.AddrAllowed(netip.MustParseAddr("10.1.2.3")) {
		t.Error("10.1.2.3 should be allowed")
	}
	if !s.AddrAllowed(netip.MustParseAddr("127.0.0.1")) {
		t.Error("127.0.0.1 should be allowed (explicitly declared)")
	}
	if s.AddrAllowed(netip.MustParseAddr("192.168.1.1")) {
		t.Error("192.168.1.1 should be rejected (undeclared private)")
	}
}

func TestPortAllowed(t *testing.T) {
	any := mustParseScope(t, "example.com")
	if !any.PortAllowed(8443) {
		t.Error("no declared ports means any port allowed")
	}
	p := mustParseScope(t, "127.0.0.1:8080")
	if !p.PortAllowed(8080) {
		t.Error("declared port should be allowed")
	}
	if p.PortAllowed(80) {
		t.Error("undeclared port 80 should be rejected even if default")
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	return u
}

func TestValidateURL(t *testing.T) {
	s := mustParseScope(t, "example.com, 127.0.0.1:8080")
	if err := s.ValidateURL(mustURL(t, "https://example.com/path?q=1")); err != nil {
		t.Errorf("in-scope URL rejected: %v", err)
	}
	if err := s.ValidateURL(mustURL(t, "http://127.0.0.1:8080/admin")); err != nil {
		t.Errorf("declared IP:port rejected: %v", err)
	}

	bad := []struct {
		raw  string
		want string
	}{
		{"ftp://example.com/", "http(s)"},
		{"http://user:pass@example.com/", "credentials"},
		{"http://other.com/", "outside the authorized scope"},
		{"http://127.0.0.1:9090/", "outside the authorized scope"},
		{"http://127.0.0.1:8080@evil.com/", "credentials"},
	}
	for _, c := range bad {
		err := s.ValidateURL(mustURL(t, c.raw))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("ValidateURL(%q) = %v, want error containing %q", c.raw, err, c.want)
		}
	}
}

func TestSummary(t *testing.T) {
	s := mustParseScope(t, "127.0.0.1:8080")
	sum := s.Summary()
	if !strings.Contains(sum, "127.0.0.1/32") || !strings.Contains(sum, "ports: 8080") {
		t.Errorf("Summary() = %q, want IP and port info", sum)
	}
}
