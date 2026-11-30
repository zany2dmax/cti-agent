// Package fleetenv loads the fleet's settings files so a command run by hand
// has the same settings systemd gives it.
//
// # WHERE THE SETTINGS LIVE
//
// The settings are split per lane under /etc/cti-agent/fleet.d: 00-core.env
// holds what every lane shares, and <lane>.env holds that lane's own.
// FLEET_ENV_FILES names the files a run loads, space-separated, core first
// and the lane's own after it. Every systemd unit sets it, and so does the
// `sudo cti-agent` wrapper for a run by hand. It is the only source: a
// process without it loads nothing and relies on its environment alone.
// Secrets are never in these files; they arrive as systemd credentials
// (secret.go).
//
// # WHY THIS EXISTS AS A PACKAGE
//
// The cti-agent wrapper exports the layout and the file list but never
// sources the files itself. Under systemd the values arrive through
// EnvironmentFile, so nothing noticed when each program grew its own reader:
// the shell runners sourced the file, mailer.py read it in Python, and
// cti-alert had its own copy of this logic in Go.
//
// cti-mailbox did not, so `sudo cti-agent cti-mailbox` - the command the
// runbook tells you to use for the dry run - failed with seven variables
// "missing" that were sitting in the settings file all along. Four
// implementations of the same idea, and the fifth thing to need it got it
// wrong.
//
// Existing environment always wins, so systemd's EnvironmentFile and an
// operator's explicit override both take precedence over the files.
package fleetenv

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/layout"
)

// CoreFile is the shared settings file, fleet.d/00-core.env in the config
// directory, for a message that tells an operator where a shared setting
// such as FLEET_OPERATOR_EMAIL goes.
func CoreFile() string { return layout.Conf(filepath.Join("fleet.d", "00-core.env")) }

// WhichFile is the wording for a message about a setting whose file the
// code cannot know (a lane allowlist named by the caller, say): it points at
// the command that does know, rather than guessing a file.
func WhichFile() string {
	return "its settings file in " + layout.Conf("fleet.d") +
		" (`sudo cti-agent fleet-config list --by-reader` shows which)"
}

// Files returns the settings files this run loads, in FLEET_ENV_FILES order
// (core first, the lane's own after it). Empty when FLEET_ENV_FILES is unset.
func Files() []string {
	return strings.Fields(os.Getenv("FLEET_ENV_FILES"))
}

// Sources names the settings files for a message, such as "config: ..." or
// "edit ..., then rerun". It says plainly when there are none, because an
// empty FLEET_ENV_FILES is the usual reason a setting reads as missing on a
// run by hand that skipped the wrapper.
func Sources() string {
	if f := Files(); len(f) > 0 {
		return strings.Join(f, " ")
	}
	return "no settings files (FLEET_ENV_FILES is unset; run it as `sudo cti-agent ...`)"
}

// Load reads the files FLEET_ENV_FILES names into the environment and
// reports how many variables it set.
//
// A missing or unreadable file is not an error: under systemd the values are
// already present and this call is a no-op, and a command that refused to run
// without the file would break the path that works. The caller's own config
// validation is what reports a genuinely missing setting, by name.
//
// A later file wins, so the lane's own file can override core. Load sets only
// what is still unset, so it reads the files last first.
func Load() int {
	dropSecretCopies()
	n := 0
	files := Files()
	for i := len(files) - 1; i >= 0; i-- {
		n += LoadFrom(files[i])
	}
	return n
}

// LoadFrom reads a specific file. Separated so it is testable without
// reaching into the environment.
func LoadFrom(path string) int {
	// #nosec G304,G703 -- path is one of FLEET_ENV_FILES, the service's own
	// configuration, so reading it is the point. The taint flow from
	// os.Getenv is real and crosses no privilege boundary: anyone who can set
	// FLEET_ENV_FILES in this process's environment can already run code as
	// this user. Deliberately not "fixed" with filepath.Clean, which
	// normalises ".." and restricts nothing - a control that looks like one
	// and is not.
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// `export KEY=value` is a natural thing to write in a file that looks
		// like shell, and the old parser silently produced a variable called
		// "export KEY".
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		// Existing environment wins: systemd's EnvironmentFile has already
		// run, and an operator who exported something on the command line
		// meant it.
		// A secret that systemd provided as a credential stays out of the
		// environment: Secret reads the credential, and an environment copy
		// would be inherited by every child (secret.go).
		if HasCredential(k) {
			continue
		}
		if _, set := os.LookupEnv(k); !set {
			if os.Setenv(k, v) == nil {
				n++
			}
		}
	}
	return n
}
