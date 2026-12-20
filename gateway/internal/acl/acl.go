// Package acl decides which client addresses may use the gateway.
//
// The gateway runs behind HAProxy and the WAF, so the TCP peer is a proxy.
// The real client address is taken from X-Real-IP only when the peer belongs
// to a trusted proxy network; any other peer is the client itself.
package acl

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Prefixes is a list of networks; a bare address is a single-host network.
type Prefixes []netip.Prefix

// ParsePrefixes accepts a comma or whitespace separated list of CIDRs and IPs.
func ParsePrefixes(value string) (Prefixes, error) {
	var result Prefixes
	for _, item := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		if strings.Contains(item, "/") {
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("invalid network %q", item)
			}
			result = append(result, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q", item)
		}
		addr = addr.Unmap()
		result = append(result, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return result, nil
}

// Contains reports whether ip belongs to one of the networks.
func (p Prefixes) Contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, prefix := range p {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// Policy is the IP access list of the gateway.
//
//   - Deny wins over everything: a listed client is always rejected.
//   - Allow, when not empty, switches to allowlist mode: only listed clients pass.
//   - Admin, when not empty, additionally restricts the user administration API.
type Policy struct {
	Allow, Deny, Admin Prefixes
}

// Decision is the result of an ACL check; Reason is empty when allowed.
type Decision struct {
	Allowed bool
	Reason  string
}

// Check applies the deny and allow lists to a client address.
func (p Policy) Check(ip netip.Addr) Decision {
	if !ip.IsValid() {
		return Decision{Reason: "unknown_ip"}
	}
	if p.Deny.Contains(ip) {
		return Decision{Reason: "denylist"}
	}
	if len(p.Allow) > 0 && !p.Allow.Contains(ip) {
		return Decision{Reason: "not_in_allowlist"}
	}
	return Decision{Allowed: true}
}

// CheckAdmin applies the administration allowlist on top of Check.
func (p Policy) CheckAdmin(ip netip.Addr) Decision {
	if decision := p.Check(ip); !decision.Allowed {
		return decision
	}
	if len(p.Admin) > 0 && !p.Admin.Contains(ip) {
		return Decision{Reason: "not_in_admin_allowlist"}
	}
	return Decision{Allowed: true}
}

// Resolver finds the client address of a request.
type Resolver struct {
	Trusted Prefixes
}

// ClientIP returns the TCP peer, or the single X-Real-IP value set by a
// trusted proxy. Headers from untrusted peers are ignored, so a client cannot
// choose its own address.
func (r Resolver) ClientIP(request *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	if !r.Trusted.Contains(peer) {
		return peer
	}
	values := request.Header.Values("X-Real-IP")
	if len(values) != 1 {
		return peer
	}
	forwarded, err := netip.ParseAddr(strings.TrimSpace(values[0]))
	if err != nil {
		return peer
	}
	return forwarded.Unmap()
}
