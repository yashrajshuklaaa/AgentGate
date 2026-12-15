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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Node's fetch sends CONNECT even for http:// URLs; key routes must work then.
func TestBrokerOverConnect(t *testing.T) {
	var gotAuth string
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		io.WriteString(w, "ok")
	}))
	defer api.Close()
	_, port, _ := net.SplitHostPort(api.Listener.Addr().String())
	keys := t.TempDir()
	os.WriteFile(filepath.Join(keys, "demo"), []byte("example.com:"+port+" Authorization Bearer real-key"), 0o600)
	p := &Proxy{ConfigDir: t.TempDir(), KeyDir: keys, Log: json.NewEncoder(&bytes.Buffer{}), Allowed: anyIP,
		TLS: api.Client().Transport.(*http.Transport).TLSClientConfig,
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}}
	srv := httptest.NewServer(p)
	defer srv.Close()

	ask := func(connectTo, host string) (int, string) {
		c, r, code := send(t, srv, connectRequest(connectTo))
		if code != 200 {
			return code, ""
		}
		for i := 0; i < 2; i++ { // two requests: the tunnel is reused
			io.WriteString(c, "GET /v1/models HTTP/1.1\r\nHost: "+host+"\r\nAuthorization: Bearer agent-guess\r\n\r\n")
			res, err := http.ReadResponse(r, nil)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if i == 1 {
				return res.StatusCode, string(body)
			}
		}
		return 0, ""
	}
	if code, body := ask("demo.agentgate:80", "demo.agentgate"); code != 200 || body != "ok" || gotAuth != "Bearer real-key" {
		t.Errorf("status %d body %q auth %q", code, body, gotAuth)
	}
	if code, _ := ask("demo.agentgate:80", "example.com"); code != 403 {
		t.Errorf("a normal host inside the tunnel must be refused: %d", code)
	}
	if code, _ := ask("demo.agentgate:443", "demo.agentgate"); code != 403 {
		t.Errorf("only port 80: %d", code)
	}
	if code, _ := ask("nope.agentgate:80", "nope.agentgate"); code != 403 || strings.Contains(gotAuth, "nope") {
		t.Errorf("unknown route: %d", code)
	}
}
