package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// brokerSuffix marks names that AgentGate answers itself, adding an API key.
const brokerSuffix = ".agentgate"

var routeName = regexp.MustCompile(`^[a-z0-9-]+$`)

type route struct{ upstream, header, value string }

// loadRoute reads DIR/NAME: "upstream-host header-name header-value".
func loadRoute(dir, name string) (route, error) {
	if !routeName.MatchString(name) {
		return route{}, errors.New("no such key route")
	}
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return route{}, errors.New("no such key route")
	}
	f := strings.SplitN(strings.TrimSpace(string(b)), " ", 3)
	if len(f) != 3 {
		return route{}, errors.New("bad key route")
	}
	return route{f[0], f[1], f[2]}, nil
}

// brokered handles http://NAME.agentgate: it calls the real API over HTTPS and
// adds the key here, so the agent never holds it.
func (p *Proxy) brokered(w http.ResponseWriter, r *http.Request, client string) bool {
	host := r.Host // also set from the URL in proxy requests
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	name, ok := strings.CutSuffix(normalize(host), brokerSuffix)
	if !ok {
		return false
	}
	ev := Event{Time: time.Now().UTC(), Client: client, Host: name + brokerSuffix, Port: "80", Decision: "allow"}
	deny := func(reason string) {
		ev.Decision, ev.Reason = "deny", reason
		p.record(ev)
		http.Error(w, "agentgate: "+reason, http.StatusForbidden)
	}
	rt, err := loadRoute(p.KeyDir, name)
	if err != nil {
		deny(err.Error())
		return true
	}
	host, port, err := net.SplitHostPort(rt.upstream)
	if err != nil {
		host, port = rt.upstream, "443"
	}
	addrs, err := p.resolve(r.Context(), host, port, p.Allowed)
	if err != nil {
		deny(err.Error())
		return true
	}
	ev.Reason = "key added for " + rt.upstream
	p.record(ev)

	// ReverseProxy streams responses and does not follow redirects,
	// so the key only ever goes to the configured host.
	(&httputil.ReverseProxy{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   p.TLS,
			DialContext:       dialer(addrs),
		},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = "https", rt.upstream, rt.upstream
			for _, h := range []string{"Authorization", "X-Api-Key", "X-Goog-Api-Key", "Cookie"} {
				pr.Out.Header.Del(h)
			}
			pr.Out.Header.Set(rt.header, rt.value)
		},
		ModifyResponse: func(res *http.Response) error {
			res.Header.Del("Set-Cookie")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			log.Printf("key route %s: %v", name, err)
			http.Error(w, "agentgate: upstream unreachable", http.StatusBadGateway)
		},
	}).ServeHTTP(w, r)
	return true
}

// listKeys prints each route and a fingerprint, never the key.
func listKeys(w io.Writer, dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		rt, err := loadRoute(dir, e.Name())
		if err != nil {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		sum := sha256.Sum256(b)
		fmt.Fprintf(w, "%s%s -> %s (%s) %x\n", e.Name(), brokerSuffix, rt.upstream, rt.header, sum[:6])
	}
}
