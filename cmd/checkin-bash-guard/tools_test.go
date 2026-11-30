package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The hook matches every tool, so the guard refuses one the beat was not
// given and lets the read-only ones through (pre-release review, 2026-11-30).
func TestOnlyTheBeatsToolsArePassed(t *testing.T) {
	for tool, want := range map[string]int{"Read": 0, "Glob": 0, "Grep": 0, "Skill": 0,
		"Task": 2, "WebFetch": 2, "Edit": 2, "mcp__x__y": 2, "": 2} {
		var errw bytes.Buffer
		in := `{"tool_name":"` + tool + `","tool_input":{}}`
		got := run(strings.NewReader(in), &errw, func(string) string { return "" }, "/opt/cti-agent/bin/checkin-bash-guard")
		if got != want {
			t.Errorf("%q: exit %d, want %d (%s)", tool, got, want, errw.String())
		}
	}
}

// A counter lock that never comes back is refused within the deadline, not
// waited on for ever.
func TestTheCounterLockHasADeadline(t *testing.T) {
	p := filepath.Join(t.TempDir(), "counts.json")
	held, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(p, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	start := time.Now()
	if err := lockWithin(f, 200*time.Millisecond); err == nil {
		t.Fatal("a held lock was taken")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("waited %s for a 200ms deadline", d)
	}
}
