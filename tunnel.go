package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

func isBrokerHost(host string) bool {
	return strings.HasSuffix(normalize(host), brokerSuffix)
}

// brokerTunnel serves key routes for clients that use CONNECT even for plain
// HTTP (Node's fetch does). AgentGate answers inside the tunnel itself, so
// nothing is forwarded except through the key route.
func (p *Proxy) brokerTunnel(w http.ResponseWriter, r *http.Request, client, port string) {
	if port != "80" {
		http.Error(w, "agentgate: key routes use port 80", http.StatusForbidden)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	done := make(chan struct{})
	l := &oneConn{conn: &tunnelConn{Conn: conn, r: buf.Reader, done: done}, done: done}
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !p.brokered(w, r, client) {
				http.Error(w, "agentgate: only key routes are available here", http.StatusForbidden)
			}
		}),
	}
	srv.Serve(l) // returns when the client closes the tunnel
}

// tunnelConn keeps bytes the HTTP server already buffered and reports Close.
type tunnelConn struct {
	net.Conn
	r    *bufio.Reader
	done chan struct{}
	once sync.Once
}

func (c *tunnelConn) Read(b []byte) (int, error) { return c.r.Read(b) }
func (c *tunnelConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// oneConn is a listener that hands out one connection, then waits for it to close.
type oneConn struct {
	conn net.Conn
	done chan struct{}
	once sync.Once
}

func (l *oneConn) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.conn.LocalAddr() }
