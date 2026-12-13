// AgentGate: learn what an agent talks to, then block everything else.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"time"
)

const usage = `usage:
  agentgate serve [-learn] [-policy FILE] [-listen ADDR]
  agentgate draft            < proxy.log   # print a policy from the log
  agentgate why HOST[:PORT]  < proxy.log   # explain decisions for a host
  agentgate check [-policy FILE] HOST[:PORT]`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	fl := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	policy := fl.String("policy", "policy.txt", "allowlist file")
	learn := fl.Bool("learn", false, "allow and record public destinations")
	listen := fl.String("listen", ":8080", "listen address")
	fl.Parse(os.Args[2:])

	switch os.Args[1] {
	case "serve":
		p := &Proxy{
			Learn:      *learn,
			PolicyPath: *policy,
			Log:        json.NewEncoder(os.Stdout),
			Resolve: func(ctx context.Context, h string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
			},
			Allowed: publicIP,
		}
		log.Printf("listening on %s (learn=%v)", *listen, *learn)
		srv := &http.Server{Addr: *listen, Handler: p, ReadHeaderTimeout: 10 * time.Second}
		log.Fatal(srv.ListenAndServe())
	case "draft":
		for _, line := range draft(os.Stdin) {
			fmt.Println(line)
		}
	case "why":
		host, port := target(fl.Arg(0), "")
		why(os.Stdin, os.Stdout, host, port)
	case "check":
		host, port := target(fl.Arg(0), "443")
		rules, err := LoadPolicy(*policy)
		if err != nil {
			log.Fatal(err)
		}
		if rule, ok := rules.Match(host, port); ok {
			fmt.Printf("ALLOWED by rule %s (IP safety is checked at connect time)\n", rule)
		} else {
			fmt.Printf("DENIED: no rule for %s:%s\n", host, port)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}

func target(s, defaultPort string) (string, string) {
	if s == "" {
		log.Fatal(usage)
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		return normalize(h), p
	}
	return normalize(s), defaultPort
}

func events(r io.Reader) []Event {
	var out []Event
	s := bufio.NewScanner(r)
	for s.Scan() {
		var e Event
		if json.Unmarshal(s.Bytes(), &e) == nil && e.Host != "" {
			out = append(out, e)
		}
	}
	return out
}

// draft lists destinations seen in learn mode that passed the IP check.
func draft(r io.Reader) []string {
	seen, bad := map[string]bool{}, map[string]bool{}
	for _, e := range events(r) {
		key := net.JoinHostPort(e.Host, e.Port)
		switch e.Decision {
		case "learn":
			seen[key] = true
		case "deny":
			bad[key] = true
		}
	}
	var out []string
	for k := range seen {
		if !bad[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func why(r io.Reader, w io.Writer, host, port string) {
	var last *Event
	n := 0
	for _, e := range events(r) {
		if e.Host == host && (port == "" || e.Port == port) {
			e := e
			last = &e
			n++
		}
	}
	if last == nil {
		fmt.Fprintf(w, "No record of %s. The request never reached AgentGate: check that the tool uses HTTP_PROXY.\n", host)
		return
	}
	fmt.Fprintf(w, "%s:%s was last %s at %s\nReason: %s\nSeen %d time(s).\n",
		last.Host, last.Port, map[string]string{"allow": "ALLOWED", "deny": "DENIED", "learn": "RECORDED"}[last.Decision],
		last.Time.Format(time.RFC3339), last.Reason, n)
}
