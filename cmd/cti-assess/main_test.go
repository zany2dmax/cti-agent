package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/assess/decktest"
	"github.com/zany2dmax/cti-agent/internal/assess/source"
	"github.com/zany2dmax/cti-agent/internal/falcon"
	"github.com/zany2dmax/cti-agent/internal/graph"
)

type fakeDrive struct {
	items []graph.DriveItem
	deck  []byte
	reads int
}

func (f *fakeDrive) DriveFolderChildren(context.Context, string, string) ([]graph.DriveItem, error) {
	return f.items, nil
}

func (f *fakeDrive) DriveItemContent(context.Context, string, string, int64) ([]byte, error) {
	f.reads++
	return f.deck, nil
}

func setup(t *testing.T) (dir string, fd *fakeDrive) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv("FLEET_HOME", dir)
	t.Setenv("FLEET_ENV_FILES", "")
	t.Setenv("ASSESS_DRIVE_ID", "b!exampledrive")
	t.Setenv("ASSESS_FOLDER", "Shared/Monthly reports")
	t.Setenv("ASSESS_ASSESSOR", "XA")
	t.Setenv("ASSESS_MODEL", "")
	t.Setenv("ASSESS_TOP_N", "")
	fd = &fakeDrive{deck: decktest.Sample(), items: []graph.DriveItem{
		{ID: "OLD1", Name: "Example Assessment 2026.12.10.pptx", ETag: "e1", Size: 100, LastModified: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)},
		{ID: "NEW1", Name: "Example Assessment 2027.01.12.pptx", ETag: "e2", Size: 100, LastModified: time.Date(2027, 1, 12, 0, 0, 0, 0, time.UTC)},
		{ID: "DRF1", Name: "DRAFT_Example Assessment 2027.02.01.pptx", ETag: "e3", Size: 100, LastModified: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)},
	}}
	old := newDrive
	newDrive = func() (source.Drive, error) { return fd, nil }
	t.Cleanup(func() { newDrive = old })
	setFalcon(t, nil, nil)
	return dir, fd
}

// fakeFalcon is a CrowdStrike where every read fails or every read works.
type fakeFalcon struct {
	err     error
	revoked int
}

func (f *fakeFalcon) CloudRules(context.Context) ([]falcon.CloudRule, error) {
	return []falcon.CloudRule{{Name: "Pulley is not painted", Provider: "azure", Failing: 1, Assessed: 2}}, f.err
}

func (f *fakeFalcon) SaaSChecks(context.Context) ([]falcon.SaaSCheck, error) {
	return []falcon.SaaSCheck{{App: "Mail", Name: "Suspicious Inbox Rules", Status: "Failed", Affected: 50, Looked: 90}}, f.err
}

func (f *fakeFalcon) Vulns(context.Context) (*falcon.VulnTotals, error) {
	return &falcon.VulnTotals{Open: 10}, f.err
}

func (f *fakeFalcon) Endpoints(context.Context) (*falcon.EndpointCounts, error) {
	return &falcon.EndpointCounts{Hosts: 5}, f.err
}

func (f *fakeFalcon) RunProbe(_ context.Context, p falcon.Probe) falcon.ProbeResult {
	if f.err != nil {
		return falcon.ProbeResult{Scope: p.Scope, Result: falcon.ProbeDenied, Detail: f.err.Error()}
	}
	return falcon.ProbeResult{Scope: p.Scope, Result: falcon.ProbeOK}
}

func (f *fakeFalcon) Revoke(context.Context) error { f.revoked++; return nil }

func setFalcon(t *testing.T, f *fakeFalcon, err error) {
	t.Helper()
	old := newFalcon
	newFalcon = func() (falconClient, error) {
		if f == nil {
			return nil, err
		}
		return f, err
	}
	t.Cleanup(func() { newFalcon = old })
}

func outArgs(dir string) []string {
	return []string{"--out", filepath.Join(dir, "s.html"), "--text-out", filepath.Join(dir, "s.txt"),
		"--subject-out", filepath.Join(dir, "s.subject"), "--brief-out", filepath.Join(dir, "b.html"),
		"--brief-name-out", filepath.Join(dir, "b.name"), "--state-out", filepath.Join(dir, "next.json")}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestARunReadsTheNewestDeckAndCommitsOnlyWhenTold(t *testing.T) {
	dir, fd := setup(t)
	if rc := run(outArgs(dir)); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if fd.reads != 1 {
		t.Errorf("%d downloads", fd.reads)
	}
	if s := read(t, filepath.Join(dir, "s.subject")); !strings.HasPrefix(s, "Compromise assessment (XA), January 2027") {
		t.Errorf("subject = %q", s)
	}
	if n := read(t, filepath.Join(dir, "b.name")); n != "assessment-brief-2027-01.html\n" {
		t.Errorf("brief name = %q", n)
	}
	for _, f := range []string{"s.html", "s.txt", "s.subject", "b.html", "next.json",
		"state/assess/decks/NEW1.pptx", "state/assess/findings-NEW1.json"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s is %v", f, fi.Mode().Perm())
		}
	}
	state := filepath.Join(dir, "state", "assess", "processed.json")
	if _, err := os.Stat(state); err == nil {
		t.Fatal("the run wrote the record before the send")
	}
	if rc := run([]string{"--commit-state", filepath.Join(dir, "next.json")}); rc != exitOK {
		t.Fatalf("commit rc = %d", rc)
	}
	p, err := source.Load(state, time.Now())
	if err != nil || len(p.Files) != 2 || p.Files[0].Outcome != source.Baseline || p.Files[1].ID != "NEW1" {
		t.Fatalf("record = %+v %v", p, err)
	}

	// The next run: nothing new, no subject, no download.
	if rc := run(outArgs(dir)); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if s := read(t, filepath.Join(dir, "s.subject")); s != "" || fd.reads != 1 {
		t.Errorf("an unchanged folder gave subject %q after %d downloads", s, fd.reads)
	}

	// A new deck: compared with last month's findings.
	fd.items = append(fd.items, graph.DriveItem{ID: "NEW2", Name: "Example Assessment 2027.02.10.pptx", ETag: "e4", Size: 100,
		LastModified: time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC)})
	if rc := run(outArgs(dir)); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if txt := read(t, filepath.Join(dir, "s.txt")); !strings.Contains(txt, "(last month 2 High") {
		t.Errorf("no comparison with last month:\n%s", txt)
	}
}

func TestADamagedRecordStopsTheRun(t *testing.T) {
	dir, fd := setup(t)
	state := filepath.Join(dir, "state", "assess", "processed.json")
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte(`{"files":[{"id":"../x","outcome":"mailed"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := run(outArgs(dir)); rc != exitErr || fd.reads != 0 {
		t.Errorf("rc = %d, %d downloads", rc, fd.reads)
	}
}

func TestALocalFileRecordsNothing(t *testing.T) {
	dir, _ := setup(t)
	deckPath := filepath.Join(dir, "deck.pptx")
	if err := os.WriteFile(deckPath, decktest.Sample(), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"--file", deckPath}, outArgs(dir)[:10]...)
	if rc := run(args); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if !strings.Contains(read(t, filepath.Join(dir, "b.html")), "EVERY FINDING") {
		t.Error("no brief")
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); err == nil {
		t.Error("--file wrote state")
	}
}

func TestCheckAndUsage(t *testing.T) {
	dir, fd := setup(t)
	if rc := run([]string{"--check"}); rc != exitOK || fd.reads != 0 {
		t.Errorf("check rc = %d, %d downloads", rc, fd.reads)
	}
	if rc := run([]string{"--out", filepath.Join(dir, "x")}); rc != exitUsage {
		t.Errorf("missing outputs: rc = %d", rc)
	}
	if rc := run([]string{"stray"}); rc != exitUsage {
		t.Errorf("stray argument: rc = %d", rc)
	}
	t.Setenv("ASSESS_FOLDER", "")
	if rc := run([]string{"--check"}); rc != exitErr {
		t.Errorf("no folder: rc = %d", rc)
	}
	t.Setenv("ASSESS_FOLDER", "x")
	t.Setenv("ASSESS_TOP_N", "zero")
	if rc := run(outArgs(dir)); rc != exitErr {
		t.Errorf("bad ASSESS_TOP_N: rc = %d", rc)
	}
}

// CrowdStrike decides what the email says about the numbers, never whether
// it goes out.
func TestCrowdStrikeNeverStopsTheEmail(t *testing.T) {
	for _, c := range []struct {
		name string
		f    *fakeFalcon
		err  error
		want string
	}{
		{"works", &fakeFalcon{}, nil, "Suspicious Inbox Rules (3a.a) 42 to 50"},
		{"every read fails", &fakeFalcon{err: &falcon.HTTPError{Status: 403, Message: "tenant detail"}}, nil, "Could not be read: Cloud Security (access denied, HTTP 403)"},
		{"bad settings", nil, errors.New("FALCON_BASE_URL is empty"), "not checked against CrowdStrike: the CrowdStrike API client's settings are not usable"},
		{"not set up", nil, nil, "not checked against CrowdStrike: " + noFalcon},
	} {
		dir, _ := setup(t)
		setFalcon(t, c.f, c.err)
		if rc := run(outArgs(dir)); rc != exitOK {
			t.Errorf("%s: rc = %d", c.name, rc)
			continue
		}
		if s := read(t, filepath.Join(dir, "s.subject")); s == "" {
			t.Errorf("%s: no subject, so nothing would be sent", c.name)
		}
		if txt := read(t, filepath.Join(dir, "s.txt")); !strings.Contains(txt, c.want) {
			t.Errorf("%s: the email does not say %q:\n%s", c.name, c.want, txt)
		}
		if txt := read(t, filepath.Join(dir, "s.txt")) + read(t, filepath.Join(dir, "b.html")); strings.Contains(txt, "tenant detail") {
			t.Errorf("%s: the API's own error text is in the mail", c.name)
		}
		if c.f != nil && c.f.revoked != 1 {
			t.Errorf("%s: the token was ended %d times", c.name, c.f.revoked)
		}
	}
}

func TestCheckFailsOnAMissingCrowdStrikeScope(t *testing.T) {
	setup(t)
	setFalcon(t, &fakeFalcon{err: errors.New("scope missing")}, nil)
	if got := checkFalcon(context.Background()); !strings.Contains(got, "SaaS Security: READ") {
		t.Errorf("the failed scopes are not named: %q", got)
	}
	if rc := run([]string{"--check"}); rc != exitErr {
		t.Errorf("rc = %d", rc)
	}
	setFalcon(t, &fakeFalcon{}, nil)
	if rc := run([]string{"--check"}); rc != exitOK {
		t.Errorf("rc = %d", rc)
	}
}
