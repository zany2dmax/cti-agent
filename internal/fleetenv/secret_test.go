package fleetenv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecretPrefersTheCredential(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "CLIENT_SECRET"), []byte("from-credential\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv("CLIENT_SECRET", "from-env")
	if got := Secret("CLIENT_SECRET"); got != "from-credential" {
		t.Fatalf("Secret = %q", got)
	}
	// Under systemd a secret comes only from its credential: one left in a
	// settings file is not used (pre-release review, 2026-11-30). A secret is
	// a name credentials.map lists.
	code := t.TempDir()
	if err := os.MkdirAll(filepath.Join(code, "share"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(code, "share", "credentials.map"), []byte("cti-jira JIRA_API_TOKEN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FLEET_CODE", code)
	t.Setenv("JIRA_API_TOKEN", "env-only")
	if got := Secret("JIRA_API_TOKEN"); got != "" {
		t.Fatalf("no credential under systemd: Secret = %q, want nothing", got)
	}
	// An ordinary setting read through Secret still comes from the
	// environment: refusing it made cti-supplier read SUPPLIER_ADDRESS as
	// unset under systemd and do nothing (2.0-rc9).
	t.Setenv("SUPPLIER_ADDRESS", "suppliers@example.test")
	if got := Secret("SUPPLIER_ADDRESS"); got != "suppliers@example.test" {
		t.Fatalf("an ordinary setting under systemd: Secret = %q", got)
	}
}

// Load drops every secret's environment copy under systemd, stored or not, so
// no child inherits one; a plain setting is kept.
func TestLoadDropsEverySecretsEnvironmentCopy(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "CLIENT_SECRET"), []byte("cred"), 0o600); err != nil {
		t.Fatal(err)
	}
	code := t.TempDir()
	if err := os.MkdirAll(filepath.Join(code, "share"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(code, "share", "credentials.map"),
		[]byte("# names\ncti-jira JIRA_API_TOKEN JIRA_EMAIL\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv("FLEET_CODE", code)
	t.Setenv("FLEET_ENV_FILES", "")
	t.Setenv("CLIENT_SECRET", "a-copy")
	t.Setenv("JIRA_API_TOKEN", "left-in-a-settings-file")
	t.Setenv("GRAPH_FOLDER", "Inbox")
	Load()
	for _, n := range []string{"CLIENT_SECRET", "JIRA_API_TOKEN"} {
		if v, ok := os.LookupEnv(n); ok {
			t.Errorf("%s is still in the environment (%q)", n, v)
		}
	}
	if os.Getenv("GRAPH_FOLDER") != "Inbox" {
		t.Error("a plain setting was dropped")
	}
}

func TestSecretWithoutSystemdIsTheEnvironment(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("QUALYS_PASSWORD", "pw")
	if got := Secret("QUALYS_PASSWORD"); got != "pw" {
		t.Fatalf("Secret = %q", got)
	}
}

func TestABadNameNeverLeavesTheFolder(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	for _, n := range []string{"../etc/passwd", "lower", "", "A/B"} {
		if HasCredential(n) {
			t.Errorf("HasCredential(%q) = true", n)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "DIRNAME"), 0o700); err != nil {
		t.Fatal(err)
	}
	if HasCredential("DIRNAME") {
		t.Error("a directory counted as a credential")
	}
}

func TestLoadDoesNotPutACredentialSecretBackInTheEnvironment(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "CLIENT_SECRET"), []byte("cred"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(t.TempDir(), "00-core.env")
	if err := os.WriteFile(env, []byte("CLIENT_SECRET=from-file\nGRAPH_FOLDER=Inbox\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv("CLIENT_SECRET", "")
	_ = os.Unsetenv("CLIENT_SECRET")
	t.Setenv("GRAPH_FOLDER", "")
	_ = os.Unsetenv("GRAPH_FOLDER")
	LoadFrom(env)
	if _, set := os.LookupEnv("CLIENT_SECRET"); set {
		t.Fatal("Load copied a credential secret into the environment")
	}
	if os.Getenv("GRAPH_FOLDER") != "Inbox" {
		t.Fatal("Load skipped an ordinary setting")
	}
}

func TestASymlinkIsNotACredential(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "CLIENT_SECRET")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if HasCredential("CLIENT_SECRET") {
		t.Fatal("a symlink counted as a credential")
	}
}

func TestLoadReadsTheLaneFilesAndTheLaterOneWins(t *testing.T) {
	d := t.TempDir()
	core, lane := filepath.Join(d, "00-core.env"), filepath.Join(d, "vmscan.env")
	if err := os.WriteFile(core, []byte("GRAPH_FOLDER=Inbox\nVMSCAN_TO=core@example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lane, []byte("VMSCAN_TO=lane@example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FLEET_ENV_FILES", core+" "+lane)
	for _, k := range []string{"GRAPH_FOLDER", "VMSCAN_TO"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	if n := Load(); n != 2 {
		t.Errorf("Load() set %d variable(s), want 2 (the lane file overrides one of core's two)", n)
	}
	if os.Getenv("GRAPH_FOLDER") != "Inbox" || os.Getenv("VMSCAN_TO") != "lane@example.test" {
		t.Fatalf("GRAPH_FOLDER=%q VMSCAN_TO=%q", os.Getenv("GRAPH_FOLDER"), os.Getenv("VMSCAN_TO"))
	}
}
