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

func TestKeyIsAddedOutsideTheAgent(t *testing.T) {
	var got http.Header
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		io.WriteString(w, "ok")
	}))
	defer api.Close()
	_, port, _ := net.SplitHostPort(api.Listener.Addr().String())
	keys := t.TempDir()
	os.WriteFile(filepath.Join(keys, "demo"), []byte("example.com:"+port+" Authorization Bearer real-key"), 0o600)

	var logs bytes.Buffer
	p := &Proxy{ConfigDir: t.TempDir(), KeyDir: keys, Log: json.NewEncoder(&logs), Allowed: anyIP,
		TLS: api.Client().Transport.(*http.Transport).TLSClientConfig,
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}}
	srv := httptest.NewServer(p)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
	get := func(target string) int {
		req, _ := http.NewRequest("GET", target, nil)
		req.Header.Set("Authorization", "Bearer agent-guess")
		req.Header.Set("X-Api-Key", "agent-guess")
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}

	if code := get("http://demo.agentgate/v1/models"); code != 200 {
		t.Fatalf("status %d", code)
	}
	if strings.Join(got.Values("Authorization"), ",") != "Bearer real-key" || got.Get("X-Api-Key") != "" {
		t.Errorf("upstream headers: %v", got)
	}
	if code := get("http://nope.agentgate/"); code != 403 {
		t.Errorf("unknown route: %d", code)
	}
	p.Allowed = publicIP
	if code := get("http://demo.agentgate/"); code != 403 {
		t.Errorf("private upstream must be refused: %d", code)
	}
	var out bytes.Buffer
	listKeys(&out, keys)
	if !strings.Contains(out.String(), "demo.agentgate -> example.com") {
		t.Errorf("list: %s", out.String())
	}
	if strings.Contains(out.String()+logs.String(), "real-key") {
		t.Error("key leaked into the list or the log")
	}
	if _, err := loadRoute(keys, "../demo"); err == nil {
		t.Error("path in route name accepted")
	}
}
