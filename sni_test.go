package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hello returns the first TLS record a real Go client sends for serverName.
func hello(t testing.TB, serverName string) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		tls.Client(c, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}).Handshake()
		c.Close()
	}()
	s.SetReadDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(s, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(s, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

func TestParseSNI(t *testing.T) {
	if got, err := parseSNI(hello(t, "Good.Test")); err != nil || got != "Good.Test" {
		t.Errorf("got %q, %v", got, err)
	}
	if got, err := parseSNI(hello(t, "")); err != nil || got != "" {
		t.Errorf("no server name: got %q, %v", got, err)
	}
	rec := hello(t, "good.test")
	for n := 0; n < len(rec); n++ { // every truncation is refused or finds nothing, never panics
		if name, err := parseSNI(rec[:n]); err == nil && name != "" {
			t.Fatalf("truncated to %d bytes still gave %q", n, name)
		}
	}
	if _, err := parseSNI([]byte("GET / HTTP/1.1\r\n\r\n")); err == nil {
		t.Error("plain text is not a hello")
	}
}

func FuzzParseSNI(f *testing.F) {
	f.Add(hello(f, "good.test"))
	f.Add(hello(f, ""))
	f.Fuzz(func(t *testing.T, b []byte) { parseSNI(b) })
}

// sniProxy returns a proxy that allows good.test on an echo server's port.
func sniProxy(t *testing.T, mode string, host string) (srvAddr, port string, logs *bytes.Buffer, tunnel func(connectTo string, payload []byte) (int, []byte)) {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	_, port, _ = net.SplitHostPort(echo.Addr().String())
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "policy.txt"), []byte(host+":"+port+"\n"), 0o600)
	if mode != "" {
		os.WriteFile(filepath.Join(dir, "mode"), []byte(mode+"\n"), 0o600)
	}
	srv, logs := testProxy(t, dir, anyIP, "127.0.0.1")
	tunnel = func(connectTo string, payload []byte) (int, []byte) {
		c, r, code := send(t, srv, connectRequest(connectTo))
		if code != 200 {
			return code, nil
		}
		c.Write(payload)
		got := make([]byte, len(payload))
		c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		n, _ := io.ReadFull(r, got)
		return code, got[:n]
	}
	return srv.Listener.Addr().String(), port, logs, tunnel
}

func TestSNIEnforce(t *testing.T) {
	_, port, logs, tun := sniProxy(t, "", "good.test")
	h := hello(t, "good.test")
	if code, got := tun("good.test:"+port, h); code != 200 || !bytes.Equal(got, h) {
		t.Errorf("matching SNI must pass: %d, %d bytes back", code, len(got))
	}
	if _, got := tun("good.test:"+port, hello(t, "GOOD.test")); len(got) == 0 {
		t.Error("case must not matter")
	}
	if _, got := tun("good.test:"+port, hello(t, "evil.test")); len(got) != 0 {
		t.Error("a different server name must be cut off")
	}
	if _, got := tun("good.test:"+port, hello(t, "")); len(got) != 0 {
		t.Error("a hello without a server name must be cut off for a named host")
	}
	if _, got := tun("good.test:"+port, []byte("ping")); string(got) != "ping" {
		t.Error("non-TLS traffic passes through unchanged")
	}
	if !strings.Contains(logs.String(), `"decision":"deny"`) || !strings.Contains(logs.String(), "does not match good.test") {
		t.Errorf("mismatch not logged: %s", logs)
	}
}

func TestSNIModes(t *testing.T) {
	for _, mode := range []string{"learn", "audit"} {
		_, port, logs, tun := sniProxy(t, mode, "good.test")
		h := hello(t, "evil.test")
		if _, got := tun("good.test:"+port, h); !bytes.Equal(got, h) {
			t.Errorf("%s mode must not cut the tunnel", mode)
		}
		if mode == "audit" && !strings.Contains(logs.String(), "would be denied: TLS server name") {
			t.Errorf("audit must log it: %s", logs)
		}
	}
}

func TestSNISkippedForIPHost(t *testing.T) {
	_, port, _, tun := sniProxy(t, "", "127.0.0.1")
	h := hello(t, "")
	if _, got := tun("127.0.0.1:"+port, h); !bytes.Equal(got, h) {
		t.Error("IP-literal hosts have no server name to check")
	}
}
