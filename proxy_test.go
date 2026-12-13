package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyMatch(t *testing.T) {
	p := Policy{"api.github.com:443", "*.pypi.org:443"}
	for host, want := range map[string]bool{
		"API.GitHub.com.": true,
		"files.pypi.org":  true,
		"pypi.org":        false,
		"evilpypi.org":    false,
		"github.com":      false,
	} {
		if _, ok := p.Match(host, "443"); ok != want {
			t.Errorf("%s: got %v", host, ok)
		}
	}
	if _, ok := p.Match("api.github.com", "22"); ok {
		t.Error("wrong port allowed")
	}
}

func TestPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "10.0.0.1": false, "127.0.0.1": false, "169.254.169.254": false,
		"100.100.100.200": false, "::1": false, "::ffff:10.0.0.1": false, "fd00:ec2::254": false,
	} {
		if got := publicIP(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: got %v", ip, got)
		}
	}
}

func TestProxy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer up.Close()
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.txt")
	os.WriteFile(path, []byte("good.test:"+port+"\n"), 0o600)

	var logs bytes.Buffer
	lookups := 0
	p := &Proxy{ConfigDir: dir, Log: json.NewEncoder(&logs),
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			lookups++
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		Allowed: func(netip.Addr) bool { return true }, // test upstream is on loopback
	}
	srv := httptest.NewServer(p)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}

	get := func(host string) int {
		res, err := c.Get("http://" + host + ":" + port)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if got := get("good.test"); got != 200 {
		t.Errorf("allowed: %d", got)
	}
	if got := get("secret-data.evil.test"); got != 403 {
		t.Errorf("denied: %d", got)
	}
	if lookups != 1 {
		t.Errorf("denied host must not be resolved; lookups=%d", lookups)
	}
	// Mode changes apply to the running proxy, and learn still blocks private IPs.
	os.WriteFile(filepath.Join(dir, "mode"), []byte("learn\n"), 0o600)
	if got := get("new.test"); got != 200 {
		t.Errorf("learn: %d", got)
	}
	p.Allowed = publicIP
	if got := get("new.test"); got != 403 {
		t.Errorf("learn must block private IPs: %d", got)
	}
	os.Remove(filepath.Join(dir, "mode"))
	if got := get("new.test"); got != 403 {
		t.Errorf("missing mode must enforce: %d", got)
	}
	if got := get("good.test"); got != 403 {
		t.Errorf("private IP must be blocked: %d", got)
	}
	var out bytes.Buffer
	why(strings.NewReader(logs.String()), &out, "secret-data.evil.test", "")
	if !strings.Contains(out.String(), "DENIED") {
		t.Errorf("why: %s", out.String())
	}
}

func TestDraft(t *testing.T) {
	log := `{"host":"a.com","port":"443","decision":"learn"}
not json
{"host":"a.com","port":"443","decision":"learn"}
{"host":"meta.test","port":"80","decision":"deny"}`
	if got := draft(strings.NewReader(log)); len(got) != 1 || got[0] != "a.com:443" {
		t.Errorf("got %v", got)
	}
}

func TestMergeKeepsExistingRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.txt")
	os.WriteFile(path, []byte("# mine\nold.com:443\n*.pypi.org:443"), 0o600)
	added, err := Merge(path, []string{"new.com:443", "files.pypi.org:443", "old.com:443", "*.evil.com:443", "[2001:db8::1]:443"})
	if err != nil || len(added) != 2 {
		t.Fatalf("added %v, err %v", added, err)
	}
	b, _ := os.ReadFile(path)
	want := "# mine\nold.com:443\n*.pypi.org:443\n[2001:db8::1]:443\nnew.com:443\n"
	if string(b) != want {
		t.Errorf("got %q", b)
	}
	rules, _ := LoadPolicy(path)
	if _, ok := rules.Match("2001:db8::1", "443"); !ok {
		t.Error("IPv6 rule must match")
	}
}

func TestDialFallsBack(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := dial(context.Background(), []string{"127.0.0.1:1", l.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
