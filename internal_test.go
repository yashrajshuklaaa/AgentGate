package main

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestInternalRule(t *testing.T) {
	const llm = "llm.models.svc.cluster.local"
	cases := []struct {
		name  string
		rules string
		host  string
		port  string
		ip    string
		ok    bool
	}{
		{"named service resolves to cluster IP", "internal " + llm + ":8000\n", llm, "8000", "10.96.5.5", true},
		{"no rule: private IP refused", "example.com:443\n", llm, "8000", "10.96.5.5", false},
		{"other port refused", "internal " + llm + ":8000\n", llm, "9999", "10.96.5.5", false},
		{"loopback refused even with a rule", "internal " + llm + ":8000\n", llm, "8000", "127.0.0.1", false},
		{"metadata IP refused even with a rule", "internal " + llm + ":8000\n", llm, "8000", "169.254.169.254", false},
		{"public IP not allowed by an internal rule", "internal " + llm + ":8000\n", llm, "8000", "93.184.216.34", false},
		{"other service refused", "internal " + llm + ":8000\n", "secrets.kube-system.svc.cluster.local", "8000", "10.96.1.1", false},
		{"wildcard ignored", "internal *.svc.cluster.local:8000\n", llm, "8000", "10.96.5.5", false},
		{"outside cluster domain ignored", "internal evil.example.com:8000\n", "evil.example.com", "8000", "10.0.0.7", false},
		{"plain rule still needs a public IP", llm + ":8000\n", llm, "8000", "10.96.5.5", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "policy.txt"), []byte(c.rules), 0o644); err != nil {
				t.Fatal(err)
			}
			p := &Proxy{ConfigDir: dir, Log: json.NewEncoder(io.Discard), Allowed: publicIP,
				Resolve: func(context.Context, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr(c.ip)}, nil
				}}
			addrs, err := p.check(context.Background(), "10.0.0.1", c.host, c.port)
			if (err == nil) != c.ok {
				t.Fatalf("err=%v addrs=%v, want ok=%v", err, addrs, c.ok)
			}
		})
	}
}

func TestInternalRuleNotUsedAsPublicRule(t *testing.T) {
	p := Policy{"internal llm.models.svc.cluster.local:8000"}
	if _, ok := p.Match("llm.models.svc.cluster.local", "8000"); ok {
		t.Fatal("an internal rule must not match as a plain rule")
	}
	if _, ok := p.Match("internal llm.models.svc.cluster.local", "8000"); ok {
		t.Fatal("rule text must not match as a host")
	}
}
