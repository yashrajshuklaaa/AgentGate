package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Event is one decision, written to stdout as a JSON line.
type Event struct {
	Time     time.Time `json:"time"`
	Client   string    `json:"client"`
	Host     string    `json:"host"`
	Port     string    `json:"port"`
	Decision string    `json:"decision"` // allow, deny or learn
	Reason   string    `json:"reason"`
}

type Proxy struct {
	Learn      bool
	PolicyPath string
	Log        *json.Encoder
	Resolve    func(context.Context, string) ([]netip.Addr, error)
	Allowed    func(netip.Addr) bool
}

// check applies policy BEFORE any DNS lookup, then filters the resolved IPs.
func (p *Proxy) check(ctx context.Context, client, host, port string) (string, error) {
	ev := Event{Time: time.Now().UTC(), Client: client, Host: normalize(host), Port: port, Decision: "allow"}
	deny := func(reason string) (string, error) {
		ev.Decision, ev.Reason = "deny", reason
		p.Log.Encode(ev)
		return "", errors.New(reason)
	}
	if p.Learn {
		ev.Decision, ev.Reason = "learn", "learn mode"
	} else {
		policy, err := LoadPolicy(p.PolicyPath) // reread so edits apply live
		if err != nil {
			return deny("cannot read policy")
		}
		rule, ok := policy.Match(host, port)
		if !ok {
			return deny("no rule allows this host and port")
		}
		ev.Reason = "rule " + rule
	}
	ips, err := p.Resolve(ctx, host)
	if err != nil || len(ips) == 0 {
		return deny("DNS lookup failed")
	}
	for _, ip := range ips {
		if !p.Allowed(ip) {
			return deny(fmt.Sprintf("resolves to non-public IP %s", ip))
		}
	}
	p.Log.Encode(ev)
	// Dial the checked IP, not the name, so DNS cannot change in between.
	return net.JoinHostPort(ips[0].String(), port), nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	client, _, _ := net.SplitHostPort(r.RemoteAddr)
	if r.Method == http.MethodConnect {
		p.connect(w, r, client)
		return
	}
	p.forward(w, r, client)
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request, client string) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	addr, err := p.check(r.Context(), client, host, port)
	if err != nil {
		http.Error(w, "agentgate: "+err.Error(), http.StatusForbidden)
		return
	}
	up, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		http.Error(w, "agentgate: upstream unreachable", http.StatusBadGateway)
		return
	}
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		log.Print(err)
		return
	}
	defer conn.Close()
	io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, buf); done <- struct{}{} }()
	go func() { io.Copy(conn, up); done <- struct{}{} }()
	<-done
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, client string) {
	if r.URL.Scheme != "http" || r.URL.Hostname() == "" {
		http.Error(w, "agentgate: proxy requests only", http.StatusBadRequest)
		return
	}
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	addr, err := p.check(r.Context(), client, r.URL.Hostname(), port)
	if err != nil {
		http.Error(w, "agentgate: "+err.Error(), http.StatusForbidden)
		return
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Host = r.URL.Host // the Host header must match what was authorized
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	res, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, "agentgate: upstream unreachable", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	for k, v := range res.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(res.StatusCode)
	io.Copy(w, res.Body)
}
