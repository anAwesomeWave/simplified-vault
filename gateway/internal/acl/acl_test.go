package acl

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func mustPrefixes(t *testing.T, value string) Prefixes {
	t.Helper()
	result, err := ParsePrefixes(value)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestParsePrefixes(t *testing.T) {
	list := mustPrefixes(t, "10.0.0.0/8, 192.168.1.7 2001:db8::/32\n::ffff:203.0.113.5")
	if len(list) != 4 {
		t.Fatalf("parsed %d prefixes", len(list))
	}
	for _, ip := range []string{"10.1.2.3", "192.168.1.7", "2001:db8::1", "203.0.113.5", "::ffff:10.9.9.9"} {
		if !list.Contains(netip.MustParseAddr(ip)) {
			t.Errorf("%s must match", ip)
		}
	}
	for _, ip := range []string{"192.168.1.8", "11.0.0.1", "2001:db9::1"} {
		if list.Contains(netip.MustParseAddr(ip)) {
			t.Errorf("%s must not match", ip)
		}
	}
	if empty := mustPrefixes(t, " , "); len(empty) != 0 {
		t.Fatal("blank list must be empty")
	}
	for _, invalid := range []string{"10.0.0.0/33", "300.1.1.1", "example.com", "10.0.0.0/"} {
		if _, err := ParsePrefixes(invalid); err == nil {
			t.Errorf("%q must be rejected", invalid)
		}
	}
}

func TestPolicy(t *testing.T) {
	ip := netip.MustParseAddr
	open := Policy{Deny: mustPrefixes(t, "203.0.113.0/24")}
	if !open.Check(ip("198.51.100.1")).Allowed {
		t.Fatal("open policy must allow unlisted clients")
	}
	if d := open.Check(ip("203.0.113.9")); d.Allowed || d.Reason != "denylist" {
		t.Fatalf("denylisted client allowed: %+v", d)
	}
	strict := Policy{Allow: mustPrefixes(t, "10.0.0.0/8"), Deny: mustPrefixes(t, "10.6.6.6"), Admin: mustPrefixes(t, "10.1.0.0/16")}
	if d := strict.Check(ip("198.51.100.1")); d.Allowed || d.Reason != "not_in_allowlist" {
		t.Fatalf("allowlist mode let a stranger in: %+v", d)
	}
	if d := strict.Check(ip("10.6.6.6")); d.Allowed || d.Reason != "denylist" {
		t.Fatalf("deny must win over allow: %+v", d)
	}
	if !strict.Check(ip("10.2.0.1")).Allowed || strict.CheckAdmin(ip("10.2.0.1")).Allowed {
		t.Fatal("admin allowlist must be narrower than the general allowlist")
	}
	if !strict.CheckAdmin(ip("10.1.0.1")).Allowed {
		t.Fatal("admin network rejected")
	}
	if (Policy{}).Check(netip.Addr{}).Allowed {
		t.Fatal("unknown address must be rejected")
	}
}

func TestResolverTrustsOnlyConfiguredProxies(t *testing.T) {
	resolver := Resolver{Trusted: mustPrefixes(t, "10.77.2.0/24")}
	request := func(peer string, realIP ...string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		for _, value := range realIP {
			r.Header.Add("X-Real-IP", value)
		}
		return resolver.ClientIP(r).String()
	}
	if got := request("10.77.2.5:1234", "198.51.100.7"); got != "198.51.100.7" {
		t.Fatalf("trusted proxy header ignored: %s", got)
	}
	if got := request("198.51.100.9:1234", "10.0.0.1"); got != "198.51.100.9" {
		t.Fatalf("untrusted peer chose its address: %s", got)
	}
	if got := request("10.77.2.5:1234", "198.51.100.7", "198.51.100.8"); got != "10.77.2.5" {
		t.Fatalf("duplicate header must be ignored: %s", got)
	}
	if got := request("10.77.2.5:1234", "not-an-ip"); got != "10.77.2.5" {
		t.Fatalf("malformed header must be ignored: %s", got)
	}
	if got := request("[::ffff:10.77.2.5]:1234", "198.51.100.7"); got != "198.51.100.7" {
		t.Fatalf("IPv4-mapped peer not recognised: %s", got)
	}
	if got := request("garbage"); got != "invalid IP" {
		t.Fatalf("unparsable peer: %s", got)
	}
}
