package modelcall

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func execFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "claude")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func noPath(string) (string, error) { return "", errors.New("not on PATH") }

// On Linux a claude the test user owns is refused, from CLAUDE_BIN or from
// the system locations: whatever runs gets the lane's model credential.
func TestOnLinuxOnlyARootOwnedClaudeRuns(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: every file is root-owned")
	}
	mine := execFile(t, 0o755)
	if _, err := findTrusted(mine, "linux", nil, noPath); err == nil || !strings.Contains(err.Error(), "not root-owned") {
		t.Errorf("a user-owned CLAUDE_BIN was accepted: %v", err)
	}
	if _, err := findTrusted("", "linux", []string{mine}, noPath); err == nil || !strings.Contains(err.Error(), "not root-owned") {
		t.Errorf("a user-owned system claude was accepted: %v", err)
	}
}

// On Linux the PATH is never searched: a claude earlier on the service's
// PATH is not the system one.
func TestOnLinuxThePathIsNotSearched(t *testing.T) {
	onPath := func(string) (string, error) { return execFile(t, 0o755), nil }
	if _, err := findTrusted("", "linux", []string{"/nonexistent/claude"}, onPath); err == nil || !strings.Contains(err.Error(), "system-wide") {
		t.Errorf("got %v", err)
	}
}

// A file that is not executable is refused anywhere.
func TestANonExecutableClaudeIsRefused(t *testing.T) {
	p := execFile(t, 0o644)
	if _, err := findTrusted(p, "darwin", nil, noPath); err == nil {
		t.Error("a non-executable CLAUDE_BIN was accepted")
	}
}

// On a Mac, the developer's own claude on the PATH is fine.
func TestOnAMacThePathIsUsed(t *testing.T) {
	mine := execFile(t, 0o755)
	got, err := findTrusted("", "darwin", nil, func(string) (string, error) { return mine, nil })
	if err != nil || got != mine {
		t.Errorf("got %q, %v", got, err)
	}
}
