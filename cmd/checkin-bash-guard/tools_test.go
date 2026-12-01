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

// fleet-board resolve and expire move lines off the shared board; they have a
// per-beat limit of their own, board_archive (Prime safeguard 14145561).
func TestBoardArchivingIsCountedAndBounded(t *testing.T) {
	home := t.TempDir()
	env := envFunc(map[string]string{"CHECKIN_BEAT_ID": "b1", "FLEET_HOME": home, "CHECKIN_MAX_BOARD_ARCHIVES": "2"})
	call := func(cmd string) int {
		var e bytes.Buffer
		in := `{"tool_name": "Bash", "tool_input": {"command": "/nonexistent/fleet-kit/fleet/bin/` + cmd + `"}}`
		return run(strings.NewReader(in), &e, env, goldenArgv0)
	}
	for i, cmd := range []string{"fleet-board resolve a1", "fleet-board expire 30"} {
		if rc := call(cmd); rc != 0 {
			t.Fatalf("call %d (%s) refused under the limit: %d", i+1, cmd, rc)
		}
	}
	if rc := call("fleet-board resolve a2"); rc != 2 {
		t.Errorf("a third archive call was allowed (rc %d); the limit is 2", rc)
	}
	if rc := call("fleet-board read"); rc != 0 {
		t.Errorf("a read was refused once the archive limit tripped: %d", rc)
	}
}
