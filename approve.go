package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
)

// ask returns the new destinations the user approves.
// The log arrives on stdin, so the questions use the terminal directly.
func ask(policy string, found []string) []string {
	rules, err := LoadPolicy(policy)
	if err != nil {
		log.Fatal(err)
	}
	var unlisted []string
	for _, d := range found {
		host, port, err := net.SplitHostPort(d)
		if err != nil || !plain(host) {
			continue
		}
		if _, ok := rules.Match(host, port); !ok {
			unlisted = append(unlisted, d)
		}
	}
	if len(unlisted) == 0 {
		return nil
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		log.Fatal("no terminal to ask on, nothing added (-yes adds all)")
	}
	defer tty.Close()
	return approve(tty, tty, unlisted)
}

// approve keeps what gets a "y" or "yes". Anything else means no.
func approve(in io.Reader, out io.Writer, found []string) []string {
	var ok []string
	s := bufio.NewScanner(in)
	for _, d := range found {
		fmt.Fprintf(out, "Allow %s? [y/N] ", d)
		if !s.Scan() {
			break
		}
		if a := strings.ToLower(strings.TrimSpace(s.Text())); a == "y" || a == "yes" {
			ok = append(ok, d)
		}
	}
	return ok
}

// plain rejects host names that could disguise a prompt or change the policy file.
func plain(host string) bool {
	return !strings.ContainsFunc(host, func(r rune) bool {
		return r <= ' ' || r > '~' || r == '*' || r == '#'
	})
}
