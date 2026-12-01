package fleetenv

// SECRETS AS SYSTEMD CREDENTIALS (RUNBOOK 11n)
//
// A secret used to reach every program as an environment variable, because
// every unit loaded all of the old single settings file. Now each unit imports only the secrets
// its programs read (ImportCredential=, from /etc/credstore.encrypted), and
// systemd decrypts them into a private in-memory folder named by
// $CREDENTIALS_DIRECTORY, one file per secret, which is removed when the run
// ends. A file is not inherited by child processes the way an environment
// variable is.
//
// Secret reads the file when systemd provided one and falls back to the
// environment otherwise, so a run by hand or a test that exports the value
// still works. Load (fleetenv.go) also refuses to copy a secret from a
// settings file into the environment when its credential is there, so the
// environment copy that the runners drop does not come back.

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/layout"
)

var credName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// maxSecret caps a credential read: a secret is a token or a password, never
// a file's worth.
const maxSecret = 64 << 10

// credentialFile is the path of name's credential, or "" when systemd gave
// this process none.
func credentialFile(name string) string {
	dir := strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY"))
	if dir == "" || !credName.MatchString(name) {
		return ""
	}
	p := filepath.Join(dir, name)
	// #nosec G703 -- dir is the folder systemd creates for this unit alone,
	// and name passed credName above (letters, digits, underscore; no
	// separator), so p cannot leave it. Lstat: a symlink is not a credential.
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	return p
}

// HasCredential reports whether systemd provided name as a credential.
func HasCredential(name string) bool { return credentialFile(name) != "" }

// Secret returns a secret's value: from its systemd credential when there is
// one. Under systemd, a name that is a secret (credentials.map lists it, or
// systemd gave it as a file) is never read from the environment: a secret left
// in a settings file was used, and inherited by every child (pre-release
// review, 2026-11-30). Any other name - Secret is also how some commands read
// ordinary settings - comes from the environment as before; refusing those too
// made the supplier lane read its request address as unset, so it did nothing
// (2.0-rc9).
// Outside systemd (a developer's checkout, a test) the environment is used.
// A trailing newline, as `echo ... | systemd-creds encrypt` leaves, is removed.
func Secret(name string) string {
	if p := credentialFile(name); p != "" {
		// #nosec G304 -- p is $CREDENTIALS_DIRECTORY/NAME, a folder systemd
		// creates for this unit alone, and NAME passed credName above.
		f, err := os.Open(p)
		if err == nil {
			defer func() { _ = f.Close() }()
			b, rerr := io.ReadAll(io.LimitReader(f, maxSecret))
			if rerr == nil {
				return strings.TrimRight(string(b), "\r\n")
			}
		}
	}
	if underSystemd() && secretNames()[name] {
		return ""
	}
	return os.Getenv(name)
}

// underSystemd is true when systemd gave this process a credentials folder.
func underSystemd() bool { return strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY")) != "" }

// dropSecretCopies unsets, under systemd, every secret's environment copy:
// each name systemd provided as a file, and each name credentials.map lists
// (a secret left in a settings file that was never stored). A child then
// inherits none of them, and Secret reads the file. Load calls it.
func dropSecretCopies() {
	if !underSystemd() {
		return
	}
	for n := range secretNames() {
		_ = os.Unsetenv(n)
	}
}

// secretNames is every name this process must treat as a secret: each one
// systemd provided as a file, and each one credentials.map lists.
func secretNames() map[string]bool {
	dir := strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY"))
	names := map[string]bool{}
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			names[e.Name()] = true
		}
	}
	code := strings.TrimSpace(os.Getenv("FLEET_CODE"))
	if code == "" {
		code = filepath.Dir(filepath.Dir(layout.Bin("x")))
	}
	// #nosec G304,G703 -- the fleet's own generated map, root-owned under FLEET_CODE;
	// FLEET_CODE is the layout the unit or the wrapper set, and anyone who can
	// change it in this process can already run code as this user.
	if b, err := os.ReadFile(filepath.Join(code, "share", "credentials.map")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			f := strings.Fields(line)
			for i := 1; i < len(f); i++ {
				names[f[i]] = true
			}
		}
	}
	for n := range names {
		if !credName.MatchString(n) {
			delete(names, n)
		}
	}
	return names
}
