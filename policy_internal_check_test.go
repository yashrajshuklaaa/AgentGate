package main

import "testing"

func TestMatchInternalExactOnly(t *testing.T) {
	p := Policy{"internal llm.models.svc.cluster.local:8000"}
	if _, ok := p.MatchInternal("llm.models.svc.cluster.local", "8000"); !ok {
		t.Fatal("exact name and port must match")
	}
	if _, ok := p.MatchInternal("LLM.models.svc.cluster.local.", "8000"); !ok {
		t.Fatal("case and a trailing dot must not matter")
	}
	if _, ok := p.MatchInternal("x.llm.models.svc.cluster.local", "8000"); ok {
		t.Fatal("subdomains must not match")
	}
}
