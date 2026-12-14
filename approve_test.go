package main

import (
	"io"
	"strings"
	"testing"
)

func TestApprove(t *testing.T) {
	in := strings.NewReader("y\n\nno\nYES\n")
	got := approve(in, io.Discard, []string{"a:443", "b:443", "c:443", "d:443", "e:443"})
	if strings.Join(got, " ") != "a:443 d:443" {
		t.Errorf("approved %v", got)
	}
}

func TestPlain(t *testing.T) {
	for host, want := range map[string]bool{
		"example.com": true, "::1": true,
		"*.com": false, "a b": false, "a\x1b[2K": false, "ex\u0430mple.com": false,
	} {
		if plain(host) != want {
			t.Errorf("plain(%q) = %v", host, !want)
		}
	}
}
