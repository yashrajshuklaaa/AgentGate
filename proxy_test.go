package main

import (
	"bufio"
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
	"sync"
	"testing"
	"time"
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

// testProxy starts a proxy whose resolver returns the given addresses.
func testProxy(t *testing.T, dir string, allowed func(netip.Addr) bool, ips ...string) (*httptest.Server, *bytes.Buffer) {
	t.Helper()
	logs := &bytes.Buffer{}
	p := &Proxy{ConfigDir: dir, Log: json.NewEncoder(logs), Allowed: allowed,
		Resolve: func(context.Context, string) (out []netip.Addr, err error) {
			for _, ip := range ips {
				out = append(out, netip.MustParseAddr(ip))
			}
			return out, nil
		}}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv, logs
}

// send writes a raw request to the proxy and returns the connection and status.
func send(t *testing.T, srv *httptest.Server, request string) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, request)
	r := bufio.NewReader(c)
	res, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return c, r, res.StatusCode
}

func connectRequest(target string) string {
	return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
}

func anyIP(netip.Addr) bool { return true } // test upstreams are on loopback

func TestConnectTunnel(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err == nil {
			io.Copy(c, c)
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(echo.Addr().String())
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "policy.txt"), []byte("good.test:"+port), 0o600)
	srv, _ := testProxy(t, dir, anyIP, "127.0.0.1")

	c, r, code := send(t, srv, connectRequest("good.test:"+port))
	if code != 200 {
		t.Fatalf("allowed CONNECT: %d", code)
	}
	io.WriteString(c, "ping")
	got := make([]byte, 4)
	if _, err := io.ReadFull(r, got); err != nil || string(got) != "ping" {
		t.Fatalf("tunnel: %q %v", got, err)
	}
	if _, _, code := send(t, srv, connectRequest("evil.test:"+port)); code != 403 {
		t.Errorf("denied CONNECT: %d", code)
	}
	if _, _, code := send(t, srv, connectRequest("good.test")); code != 400 {
		t.Errorf("CONNECT without port: %d", code)
	}
}

func TestAuditMode(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer up.Close()
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "mode"), []byte("audit\n"), 0o600)
	srv, logs := testProxy(t, dir, anyIP, "127.0.0.1")

	if _, _, code := send(t, srv, connectRequest("new.test:"+port)); code != 200 {
		t.Fatalf("audit must allow: %d", code)
	}
	var out bytes.Buffer
	why(strings.NewReader(logs.String()), &out, "new.test", "")
	if !strings.Contains(out.String(), "would be denied") {
		t.Errorf("why: %s", out.String())
	}
	if got := draft(strings.NewReader(logs.String())); len(got) != 1 {
		t.Errorf("draft: %v", got)
	}
}

// A name that answers with any private address is refused (DNS rebinding).
func TestRebindingRefused(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "policy.txt"), []byte("good.test:443"), 0o600)
	for _, ips := range [][]string{{"169.254.169.254"}, {"8.8.8.8", "10.0.0.1"}} {
		srv, _ := testProxy(t, dir, publicIP, ips...)
		if _, _, code := send(t, srv, connectRequest("good.test:443")); code != 403 {
			t.Errorf("%v: got %d", ips, code)
		}
	}
}

// Changing the policy under load must never let an unlisted host through.
func TestPolicyReloadUnderLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.txt")
	os.WriteFile(path, []byte("a.test:443"), 0o600)
	srv, _ := testProxy(t, dir, publicIP, "10.0.0.1")

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(c, connectRequest("evil.test:443"))
			res, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
			if err != nil || res.StatusCode != 403 {
				t.Errorf("unlisted host: %v %v", res, err)
			}
		}()
		os.WriteFile(path+".tmp", []byte("b.test:443"), 0o600)
		os.Rename(path+".tmp", path)
	}
	wg.Wait()
}

func FuzzPolicyMatch(f *testing.F) {
	for _, s := range []string{"api.github.com", "files.pypi.org", ".pypi.org", "PYPI.ORG.", "evilpypi.org", ""} {
		f.Add(s, "443")
	}
	policy := Policy{"api.github.com:443", "*.pypi.org:443"}
	f.Fuzz(func(t *testing.T, host, port string) {
		if _, ok := policy.Match(host, port); !ok {
			return
		}
		h := normalize(host)
		sub := strings.HasSuffix(h, ".pypi.org") && len(h) > len(".pypi.org")
		if port != "443" || (h != "api.github.com" && !sub) {
			t.Errorf("allowed %q port %q", host, port)
		}
	})
}

// A destination blocked in enforce mode can still be learned afterwards.
func TestDraftAfterDenial(t *testing.T) {
	log := `{"host":"a.com","port":"443","decision":"deny","reason":"no rule allows this host and port"}
{"host":"a.com","port":"443","decision":"learn","reason":"learn mode"}`
	if got := draft(strings.NewReader(log)); len(got) != 1 {
		t.Errorf("got %v", got)
	}
}
