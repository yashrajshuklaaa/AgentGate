// AgentGate: learn what an agent talks to, then block everything else.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const usage = `usage:
  agentgate serve  [-config DIR] [-listen ADDR] [-max-conns N]
  agentgate status [-config DIR]                  # mode and policy fingerprint
  agentgate keys   [-keys DIR]                    # list key routes (never the keys)
  agentgate draft  [-policy FILE] [-yes] < log    # add new destinations to FILE
  agentgate why HOST[:PORT]       < proxy.log     # explain decisions for a host
  agentgate check  [-policy FILE] HOST[:PORT]`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	fl := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	policy := fl.String("policy", "policy.txt", "allowlist file")
	config := fl.String("config", ".", "directory holding policy.txt and mode")
	maxConns := fl.Int("max-conns", 256, "maximum concurrent requests")
	keys := fl.String("keys", "/etc/agentgate-keys", "directory of API key routes")
	yes := fl.Bool("yes", false, "draft: add without asking")
	listen := fl.String("listen", ":8080", "listen address")
	fl.Parse(os.Args[2:])

	switch os.Args[1] {
	case "serve":
		if *maxConns < 1 {
			log.Fatal("-max-conns must be at least 1")
		}
		p := &Proxy{
			ConfigDir: *config,
			Slots:     make(chan struct{}, *maxConns),
			Log:       json.NewEncoder(os.Stdout),
			Resolve: func(ctx context.Context, h string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
			},
			Allowed: publicIP,
			KeyDir:  *keys,
		}
		log.Printf("listening on %s (mode=%s)", *listen, Mode(*config))
		srv := &http.Server{Addr: *listen, Handler: p, ReadHeaderTimeout: 10 * time.Second}
		log.Fatal(srv.ListenAndServe())
	case "keys":
		listKeys(os.Stdout, *keys)
	case "status":
		b, err := os.ReadFile(filepath.Join(*config, "policy.txt"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Fatal(err)
		}
		fmt.Printf("%s %x\n", Mode(*config), sha256.Sum256(b))
	case "draft":
		found := draft(os.Stdin)
		if !*yes {
			found = ask(*policy, found)
		}
		added, err := Merge(*policy, found)
		if err != nil {
			log.Fatal(err)
		}
		for _, a := range added {
			fmt.Println("+ " + a)
		}
		fmt.Printf("%d new destination(s) added to %s\n", len(added), *policy)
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
		} else if rule, ok := rules.MatchInternal(host, port); ok {
			fmt.Printf("ALLOWED by rule %s (may resolve to a private cluster address)\n", rule)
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

// draft lists destinations seen in learn or audit mode that passed the IP check.
func draft(r io.Reader) []string {
	seen, bad := map[string]bool{}, map[string]bool{}
	for _, e := range events(r) {
		key := net.JoinHostPort(e.Host, e.Port)
		switch e.Decision {
		case "learn", "audit":
			seen[key] = true
		case "deny":
			// "No rule" is what draft exists to fix; other denials still count.
			if e.Reason != noRule {
				bad[key] = true
			}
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
		last.Host, last.Port, map[string]string{"allow": "ALLOWED", "deny": "DENIED", "learn": "RECORDED", "audit": "ALLOWED (audit)"}[last.Decision],
		last.Time.Format(time.RFC3339), last.Reason, n)
}
