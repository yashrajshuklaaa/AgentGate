package main

import (
	"bufio"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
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
		if strings.HasPrefix(rule, internalPrefix) {
			continue
		}
		h, rulePort, err := net.SplitHostPort(rule) // handles [IPv6]:port
		if err != nil || rulePort != port {
			continue
		}
		if h == host || (strings.HasPrefix(h, "*.") && len(host) > len(h)-1 && strings.HasSuffix(host, h[1:])) {
			return rule, true
		}
	}
	return "", false
}

// internalPrefix marks a rule for one in-cluster service, for example
//
//	internal ollama.models.svc.cluster.local:11434
//
// Only that exact name is allowed to resolve to a private address.
const internalPrefix = "internal "

const clusterSuffix = ".svc.cluster.local"

// MatchInternal returns the internal rule for host:port. The host must be an
// exact cluster service name: no wildcards, no other domains.
func (p Policy) MatchInternal(host, port string) (string, bool) {
	host = normalize(host)
	for _, rule := range p {
		entry, ok := strings.CutPrefix(rule, internalPrefix)
		if !ok {
			continue
		}
		h, rulePort, err := net.SplitHostPort(strings.TrimSpace(entry))
		if err != nil || rulePort != port || h != host {
			continue
		}
		if strings.Contains(h, "*") || !strings.HasSuffix(h, clusterSuffix) || len(h) == len(clusterSuffix) {
			continue
		}
		return rule, true
	}
	return "", false
}

// internalIP is what an internal rule may resolve to: a private address,
// never loopback, link-local (cloud metadata) or anything public.
func internalIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast()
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

// Mode reads DIR/mode. Anything but "learn" or "audit" means enforce (fail closed).
func Mode(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "mode"))
	if m := strings.TrimSpace(string(b)); err == nil && (m == "learn" || m == "audit") {
		return m
	}
	return "enforce"
}

// Merge appends destinations that the policy file does not already allow.
// Existing lines and comments are kept. It returns what was added.
func Merge(path string, found []string) ([]string, error) {
	rules, err := LoadPolicy(path)
	if err != nil {
		return nil, err
	}
	var added []string
	for _, entry := range found {
		host, port, err := net.SplitHostPort(entry)
		if err != nil {
			continue
		}
		// Logs are input: never let one create a wildcard or a comment.
		if !plain(host) {
			continue
		}
		if _, ok := rules.Match(host, port); !ok {
			added = append(added, entry)
			rules = append(rules, strings.ToLower(entry))
		}
	}
	sort.Strings(added)
	if len(added) == 0 {
		return nil, nil
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if len(old) > 0 && old[len(old)-1] != '\n' {
		old = append(old, '\n')
	}
	old = append(old, strings.Join(added, "\n")+"\n"...)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, old, 0o644); err != nil {
		return nil, err
	}
	return added, os.Rename(tmp, path)
}
