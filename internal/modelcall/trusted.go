package modelcall

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// FindTrusted returns the claude CLI to run, held to the rules model-lane.sh
// applies (ml_find_claude, ml_claude_trusted), so a Go command that resolves
// the CLI itself - `cti-mailbrief --check` run by run-credcheck, which sets no
// CLAUDE_BIN - runs only what a lane's runner would have run.
//
// CLAUDE_BIN wins when set. Otherwise, on Linux, only the system locations: a
// claude earlier on the service's PATH, or in a writable home, is not looked
// at. On Linux the file must be root-owned and not group- or world-writable,
// because whatever it is runs with the lane's model credential in its
// environment. On a Mac (a developer's machine) the PATH is searched, as the
// shell library does.
func FindTrusted(claudeBin string) (string, error) {
	return findTrusted(claudeBin, runtime.GOOS, []string{"/usr/bin/claude", "/usr/local/bin/claude"}, exec.LookPath)
}

func findTrusted(claudeBin, goos string, system []string, lookPath func(string) (string, error)) (string, error) {
	bin := claudeBin
	if bin == "" {
		if goos == "linux" {
			for _, c := range system {
				if isExec(c) {
					bin = c
					break
				}
			}
			if bin == "" {
				return "", errors.New("the claude CLI is not installed system-wide (/usr/bin or /usr/local/bin), and CLAUDE_BIN is not set")
			}
		} else {
			p, err := lookPath("claude")
			if err != nil {
				return "", errors.New("the claude CLI was not found (set CLAUDE_BIN)")
			}
			bin = p
		}
	}
	if !isExec(bin) {
		return "", fmt.Errorf("CLAUDE_BIN=%s is not an executable file", bin)
	}
	if goos == "linux" {
		if err := rootOwned(bin); err != nil {
			return "", err
		}
	}
	return bin, nil
}

func isExec(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

// rootOwned follows symlinks, as `stat -L` does in the shell check.
func rootOwned(p string) error {
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot read its owner", p)
	}
	if st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is not root-owned and read-only to others (owner uid %d, mode %o): "+
			"install Claude Code system-wide", p, st.Uid, fi.Mode().Perm())
	}
	return nil
}
