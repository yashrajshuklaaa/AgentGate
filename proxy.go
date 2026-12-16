package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"time"
)

const noRule = "no rule allows this host and port"

// Event is one decision, written to stdout as a JSON line.
type Event struct {
	Time     time.Time `json:"time"`
	Client   string    `json:"client"`
	Host     string    `json:"host"`
	Port     string    `json:"port"`
	Decision string    `json:"decision"` // allow, deny, learn or audit
	Reason   string    `json:"reason"`
}

type Proxy struct {
	ConfigDir string        // holds policy.txt and mode, both reread on every request
	Slots     chan struct{} // limits concurrent requests; nil means no limit
	Log       *json.Encoder
	logMu     sync.Mutex // json.Encoder is not safe for concurrent use
	Resolve   func(context.Context, string) ([]netip.Addr, error)
	Allowed   func(netip.Addr) bool
	KeyDir    string      // API key routes, see broker.go
	TLS       *tls.Config // for those routes; nil means system defaults
}

func (p *Proxy) record(ev Event) {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	p.Log.Encode(ev)
}

// check applies policy BEFORE any DNS lookup, then filters the resolved IPs.
func (p *Proxy) check(ctx context.Context, client, host, port string) ([]string, error) {
	ev := Event{Time: time.Now().UTC(), Client: client, Host: normalize(host), Port: port, Decision: "allow"}
	deny := func(reason string) ([]string, error) {
		ev.Decision, ev.Reason = "deny", reason
		p.record(ev)
		return nil, errors.New(reason)
	}
	mode := Mode(p.ConfigDir)
	allowed := p.Allowed
	if mode == "learn" {
		ev.Decision, ev.Reason = "learn", "learn mode"
	} else {
		policy, err := LoadPolicy(filepath.Join(p.ConfigDir, "policy.txt"))
		if err != nil {
			return deny("cannot read policy")
		}
		rule, ok := policy.Match(host, port)
		if irule, iok := policy.MatchInternal(host, port); iok {
			rule, ok, allowed = irule, true, internalIP
		}
		switch {
		case ok:
			ev.Reason = "rule " + rule
		case mode == "audit":
			ev.Decision, ev.Reason = "audit", "would be denied: "+noRule
		default:
			return deny(noRule)
		}
	}
	addrs, err := p.resolve(ctx, host, port, allowed)
	if err != nil {
		return deny(err.Error())
	}
	p.record(ev)
	return addrs, nil
}

// resolve looks host up and refuses it unless every address is allowed.
// Callers dial these addresses, not the name, so DNS cannot change in between.
func (p *Proxy) resolve(ctx context.Context, host, port string, allowed func(netip.Addr) bool) ([]string, error) {
	ips, err := p.Resolve(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("DNS lookup failed")
	}
	addrs := make([]string, len(ips))
	for i, ip := range ips {
		if !allowed(ip) {
			return nil, fmt.Errorf("resolves to non-public IP %s", ip)
		}
		addrs[i] = net.JoinHostPort(ip.String(), port)
	}
	return addrs, nil
}

func dialer(addrs []string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, addrs) }
}

// dial tries each checked address until one answers.
func dial(ctx context.Context, addrs []string) (conn net.Conn, err error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for i, addr := range addrs {
		// Share the remaining time so one dead address cannot use it all.
		deadline, _ := ctx.Deadline()
		d := net.Dialer{Timeout: time.Until(deadline) / time.Duration(len(addrs)-i)}
		if conn, err = d.DialContext(ctx, "tcp", addr); err == nil {
			return conn, nil
		}
	}
	return nil, err
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.Slots != nil {
		select {
		case p.Slots <- struct{}{}:
			defer func() { <-p.Slots }()
		default:
			http.Error(w, "agentgate: too many connections", http.StatusServiceUnavailable)
			return
		}
	}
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
	if isBrokerHost(host) {
		p.brokerTunnel(w, r, client, port)
		return
	}
	addrs, err := p.check(r.Context(), client, host, port)
	if err != nil {
		http.Error(w, "agentgate: "+err.Error(), http.StatusForbidden)
		return
	}
	up, err := dial(r.Context(), addrs)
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
	first, ok := p.sniGate(conn, buf.Reader, client, host, port)
	if !ok {
		return
	}
	if _, err := up.Write(first); err != nil {
		return
	}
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
	if p.brokered(w, r, client) {
		return
	}
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	addrs, err := p.check(r.Context(), client, r.URL.Hostname(), port)
	if err != nil {
		http.Error(w, "agentgate: "+err.Error(), http.StatusForbidden)
		return
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx, addrs)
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
