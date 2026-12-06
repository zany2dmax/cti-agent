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

// The counter is never opened through a link or as anything but a plain file:
// a symlink, hard link, FIFO or directory at the beat's counter name, or a
// linked counter directory, refuses the call and leaves the target alone
// (Prime threat 14508207).
func TestTheCounterIsNeverWrittenThroughALink(t *testing.T) {
	in := `{"tool_name": "Bash", "tool_input": {"command": "/nonexistent/fleet-kit/fleet/bin/fleet-board read"}}`
	setups := map[string]func(t *testing.T, dir, victim string){
		"symlink": func(t *testing.T, dir, victim string) {
			if err := os.Symlink(victim, filepath.Join(dir, "b1.json")); err != nil {
				t.Fatal(err)
			}
		},
		"hard link": func(t *testing.T, dir, victim string) {
			if err := os.Link(victim, filepath.Join(dir, "b1.json")); err != nil {
				t.Fatal(err)
			}
		},
		"fifo": func(t *testing.T, dir, _ string) {
			if err := syscall.Mkfifo(filepath.Join(dir, "b1.json"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, dir, _ string) {
			if err := os.Mkdir(filepath.Join(dir, "b1.json"), 0o700); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range setups {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			dir := filepath.Join(home, "state", "checkin-counts")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			victim := filepath.Join(home, "victim.txt")
			if err := os.WriteFile(victim, []byte("keep me\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			setup(t, dir, victim)
			var e bytes.Buffer
			rc := run(strings.NewReader(in), &e, envFunc(map[string]string{"CHECKIN_BEAT_ID": "b1", "FLEET_HOME": home}), goldenArgv0)
			if rc != 2 || !strings.Contains(e.String(), "the beat's counter could not be updated") {
				t.Fatalf("rc %d %q, want a refusal", rc, e.String())
			}
			if got, _ := os.ReadFile(victim); string(got) != "keep me\n" {
				t.Fatalf("the target was rewritten: %q", got)
			}
		})
	}
	t.Run("linked directory", func(t *testing.T) {
		home := t.TempDir()
		elsewhere := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, filepath.Join(home, "state", "checkin-counts")); err != nil {
			t.Fatal(err)
		}
		var e bytes.Buffer
		rc := run(strings.NewReader(in), &e, envFunc(map[string]string{"CHECKIN_BEAT_ID": "b1", "FLEET_HOME": home}), goldenArgv0)
		if rc != 2 {
			t.Fatalf("rc %d %q, want a refusal", rc, e.String())
		}
		if _, err := os.Stat(filepath.Join(elsewhere, "b1.json")); err == nil {
			t.Fatal("a counter was written through the linked directory")
		}
	})
	// And a plain counter still counts.
	home := t.TempDir()
	var e bytes.Buffer
	if rc := run(strings.NewReader(in), &e, envFunc(map[string]string{"CHECKIN_BEAT_ID": "b1", "FLEET_HOME": home}), goldenArgv0); rc != 0 {
		t.Fatalf("a plain counter was refused: %d %q", rc, e.String())
	}
}

// A beat id must be a plain file name starting with a letter or digit.
func TestABeatIDMustBeAPlainFileName(t *testing.T) {
	in := `{"tool_name": "Bash", "tool_input": {"command": "/nonexistent/fleet-kit/fleet/bin/fleet-board read"}}`
	for _, id := range []string{"..", ".", ".hidden", "-x", "a/b", "../x", strings.Repeat("a", 65)} {
		var e bytes.Buffer
		rc := run(strings.NewReader(in), &e, envFunc(map[string]string{"CHECKIN_BEAT_ID": id, "FLEET_HOME": t.TempDir()}), goldenArgv0)
		if rc != 2 || !strings.Contains(e.String(), "the beat's counter is not configured") {
			t.Errorf("%q: rc %d %q, want refused", id, rc, e.String())
		}
	}
	for _, id := range []string{"20261206T120000-4242", "b1", "beat-2"} {
		var e bytes.Buffer
		if rc := run(strings.NewReader(in), &e, envFunc(map[string]string{"CHECKIN_BEAT_ID": id, "FLEET_HOME": t.TempDir()}), goldenArgv0); rc != 0 {
			t.Errorf("%q: rc %d %q, want allowed", id, rc, e.String())
		}
	}
}

// The hook input is read up to a cap and an event past it is refused, not
// buffered whole (Prime threat 14508206).
func TestAnOversizedHookInputIsRefused(t *testing.T) {
	cmd := strings.Repeat("a", maxHookInput)
	in := `{"tool_name": "Bash", "tool_input": {"command": "` + cmd + `"}}`
	var e bytes.Buffer
	if rc := run(strings.NewReader(in), &e, func(string) string { return "" }, goldenArgv0); rc != 2 ||
		!strings.Contains(e.String(), "the hook input is larger than") {
		t.Fatalf("rc %d %q, want refused as too large", rc, e.String())
	}
	// A reader that never ends is refused too, after the cap, not read for ever.
	e.Reset()
	if rc := run(endless{}, &e, func(string) string { return "" }, goldenArgv0); rc != 2 {
		t.Fatalf("an endless input: rc %d %q", rc, e.String())
	}
	// Just under the cap is still parsed (and refused for its own reason here).
	small := `{"tool_name": "Read", "tool_input": {}}`
	e.Reset()
	if rc := run(strings.NewReader(small+strings.Repeat(" ", maxHookInput-len(small))), &e, func(string) string { return "" }, goldenArgv0); rc != 0 {
		t.Fatalf("an input at the cap was refused: %d %q", rc, e.String())
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}
