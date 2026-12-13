package main

import (
	"bufio"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"strings"
)

// Policy is a list of allowed "host:port" entries.
// The host may start with "*." to allow any subdomain.
type Policy []string

// LoadPolicy reads one entry per line. A missing file allows nothing.
func LoadPolicy(path string) (Policy, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var p Policy
	s := bufio.NewScanner(f)
	for s.Scan() {
		line, _, _ := strings.Cut(s.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			p = append(p, strings.ToLower(line))
		}
	}
	return p, s.Err()
}

// Match returns the rule that allows host:port.
func (p Policy) Match(host, port string) (string, bool) {
	host = normalize(host)
	for _, rule := range p {
		i := strings.LastIndex(rule, ":")
		if i < 0 || rule[i+1:] != port {
			continue
		}
		h := rule[:i]
		if h == host || (strings.HasPrefix(h, "*.") && strings.HasSuffix(host, h[1:])) {
			return rule, true
		}
	}
	return "", false
}

func normalize(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

var blockedRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT, also used by some clouds
	netip.MustParsePrefix("64:ff9b::/96"),  // NAT64 can wrap private IPv4
}

// publicIP reports whether an address is safe to dial (anti-SSRF).
func publicIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range blockedRanges {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
