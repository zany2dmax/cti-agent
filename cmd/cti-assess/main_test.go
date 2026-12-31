package main

import (
	"context"
	"errors"
	"github.com/zany2dmax/cti-agent/internal/assess/judge"
	"github.com/zany2dmax/cti-agent/internal/assess/live"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
	"github.com/zany2dmax/cti-agent/internal/modelcall"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	return &falcon.VulnTotals{Open: 10, KEV: 3}, f.err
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
		"--brief-pdf-out", filepath.Join(dir, "b.pdf"),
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
	for _, f := range []string{"s.html", "s.txt", "s.subject", "b.html", "b.pdf", "next.json",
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
	args := append([]string{"--file", deckPath}, outArgs(dir)[:12]...)
	if rc := run(args); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if !strings.Contains(read(t, filepath.Join(dir, "b.html")), "EVERY FINDING") {
		t.Error("no brief")
	}
	if !strings.HasPrefix(read(t, filepath.Join(dir, "b.pdf")), "%PDF-1.4\n") {
		t.Error("no PDF of the brief")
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

type fakeModel struct {
	answer func(string) string
	err    error
}

func (f fakeModel) Run(_ context.Context, in string) (string, modelcall.Usage, error) {
	if f.err != nil {
		return "", modelcall.Usage{}, f.err
	}
	return f.answer(in), modelcall.Usage{}, nil
}

// The model decides the order of the list, never whether the email goes out.
func TestTheRankingNeverStopsTheEmail(t *testing.T) {
	first := regexp.MustCompile(`(?m)^(C\d+) .*\n(F\d+) `)
	lists := func(in string) string {
		var ps []string
		for _, m := range first.FindAllStringSubmatch(in, 10) {
			ps = append(ps, `{"candidate":"`+m[1]+`","reason":"Zebra crossing.","facts":["`+m[2]+`"]}`)
		}
		return `{"schema":"cti-assess-judgement/1","top":[` + strings.Join(ps, ",") + `],"unsure":"","refusal":null}`
	}
	for _, c := range []struct {
		name, model string
		m           fakeModel
		noCLI       error
		want        string
	}{
		{"works", "some-model", fakeModel{answer: lists}, nil, "Why: Zebra crossing"},
		{"no model", "", fakeModel{}, nil, "not by AI: no AI model is set"},
		{"no CLI", "some-model", fakeModel{}, errors.New("/secret/path missing"), "not by AI: the AI could not be run"},
		{"call fails", "some-model", fakeModel{err: errors.New("secret detail")}, nil, "not by AI: the AI gave no usable answer"},
		{"nonsense", "some-model", fakeModel{answer: func(string) string { return "ok" }}, nil, "not by AI: the AI gave no usable answer"},
		{"refuses", "some-model", fakeModel{answer: func(string) string {
			return `{"schema":"cti-assess-judgement/1","top":[],"refusal":{"reason":"secret detail"}}`
		}}, nil, "not by AI: the AI refused"},
	} {
		dir, _ := setup(t)
		t.Setenv("ASSESS_MODEL", c.model)
		old := newModel
		newModel = func(_, _ string, limit time.Duration) (judge.Runner, error) {
			if limit > 2*time.Minute {
				t.Errorf("the ranking call may take %s", limit)
			}
			return c.m, c.noCLI
		}
		rc := run(outArgs(dir))
		newModel = old
		if rc != exitOK || read(t, filepath.Join(dir, "s.subject")) == "" {
			t.Errorf("%s: rc = %d, or no subject", c.name, rc)
			continue
		}
		txt := read(t, filepath.Join(dir, "s.txt"))
		if !strings.Contains(txt, c.want) {
			t.Errorf("%s: the email does not say %q:\n%s", c.name, c.want, txt)
		}
		if strings.Contains(txt+read(t, filepath.Join(dir, "b.html")), "secret") {
			t.Errorf("%s: an error's own text is in the mail", c.name)
		}
	}
}

func TestARunWithMorePlacesThanActionsDoesNotBlameTheAI(t *testing.T) {
	dir, _ := setup(t)
	t.Setenv("ASSESS_MODEL", "some-model")
	t.Setenv("ASSESS_TOP_N", "50")
	old := newModel
	newModel = func(string, string, time.Duration) (judge.Runner, error) {
		return fakeModel{err: errors.New("asked")}, nil
	}
	defer func() { newModel = old }()
	if rc := run(outArgs(dir)); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if txt := read(t, filepath.Join(dir, "s.txt")); !strings.Contains(txt, "not by AI: there are no more actions than places") {
		t.Errorf("the email:\n%s", txt)
	}
}

func TestPointsForExploitedVulnerabilitiesNeedAReading(t *testing.T) {
	cs := []rank.Candidate{{Key: "3", Theme: "vulnerabilities"}}
	for name, c := range map[string]struct {
		r    *live.Result
		want bool
	}{"read": {&live.Result{Vulns: &falcon.VulnTotals{KEV: 3}}, true}, "not read": {&live.Result{}, false}, "no client": {nil, false}} {
		if got := withReadings(cs, c.r)[0].Score > 0; got != c.want {
			t.Errorf("%s: points = %v", name, got)
		}
	}
}

func TestTheEmailIsStampedWithTheTicketsItsOwnRunListed(t *testing.T) {
	dir, fd := setup(t)
	for i := range fd.items {
		fd.items[i].WebURL = "https://example.sharepoint.com/sites/x/" + fd.items[i].ID + ".pptx?web=1&action=edit"
	}
	at := func(n string) string { return filepath.Join(dir, n) }
	if rc := run(append(outArgs(dir), "--tickets-out", at("t.json"), "--report-out", at("r.json"))); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if s := read(t, at("t.json")); !strings.Contains(s, "NEW1.pptx?web=1") || !strings.Contains(s, "action=view") || strings.Contains(s, "action=edit") {
		t.Errorf("the tickets have no deck link:\n%s", s)
	}
	fi, err := os.Stat(at("r.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the report: %v %v", fi, err)
	}
	before := read(t, at("s.html"))
	stamp := []string{"--stamp-tickets", at("refs.json"), "--report-in", at("r.json"), "--out", at("s.html"), "--text-out", at("s.txt"),
		"--brief-out", at("b.html"), "--brief-pdf-out", at("b.pdf")}
	// No refs file: the same email, every ticket unknown.
	if rc := run(stamp); rc != exitOK || read(t, at("s.html")) != before {
		t.Fatalf("rc = %d, or the email changed", rc)
	}
	if err := os.WriteFile(at("refs.json"), []byte(`{"actions":{"mfa":{"key":"SEC-7","url":"https://example.atlassian.net/browse/SEC-7","action":"created"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := run(stamp); rc != exitOK || !strings.Contains(read(t, at("s.html")), "SEC-7") || !strings.Contains(read(t, at("b.html")), "SEC-7") {
		t.Errorf("rc = %d, or the key is missing", rc)
	}
	if rc := run([]string{"--stamp-tickets", at("refs.json")}); rc != exitUsage {
		t.Errorf("no --report-in: rc = %d", rc)
	}
}

// The email can fail after the tickets are filed. The next run must not ask
// the model again and file another list.
func TestARepeatedRunFilesTheSameList(t *testing.T) {
	dir, fd := setup(t)
	t.Setenv("ASSESS_MODEL", "some-model")
	t.Setenv("ASSESS_TOP_N", "4")
	cands := regexp.MustCompile(`(?m)^(C\d+) .*\n(F\d+) `)
	asked := 0
	old := newModel
	t.Cleanup(func() { newModel = old })
	newModel = func(_, _ string, _ time.Duration) (judge.Runner, error) {
		return fakeModel{answer: func(in string) string {
			ms := cands.FindAllStringSubmatch(in, -1)
			if asked++; asked > 1 { // another mind: the list from the other end
				slices.Reverse(ms)
			}
			var ps []string
			for _, m := range ms[:4] {
				ps = append(ps, `{"candidate":"`+m[1]+`","reason":"Zebra crossing.","facts":["`+m[2]+`"]}`)
			}
			return `{"schema":"cti-assess-judgement/1","top":[` + strings.Join(ps, ",") + `],"unsure":"","refusal":null}`
		}}, nil
	}
	slugs := func() string {
		t.Helper()
		rep, tick := filepath.Join(dir, "r.json"), filepath.Join(dir, "t.json")
		if rc := run(append(outArgs(dir), "--tickets-out", tick, "--report-out", rep)); rc != exitOK {
			t.Fatalf("rc = %d", rc)
		}
		// The stamped email is the same email, the model's reasons included.
		before := read(t, filepath.Join(dir, "s.html"))
		if rc := run([]string{"--stamp-tickets", filepath.Join(dir, "none.json"), "--report-in", rep, "--out", filepath.Join(dir, "s.html"),
			"--text-out", filepath.Join(dir, "s.txt"), "--brief-out", filepath.Join(dir, "b.html")}); rc != exitOK || read(t, filepath.Join(dir, "s.html")) != before {
			t.Errorf("rc = %d, or stamping changed a list made by AI", rc)
		}
		return strings.Join(regexp.MustCompile(`"slug": *"[^"]+"`).FindAllString(read(t, tick), -1), " ")
	}
	first := slugs()
	if again := slugs(); again != first || asked != 1 {
		t.Errorf("asked %d times:\n%s\n%s", asked, first, again)
	}
	for i := range fd.items { // the assessor corrects the deck: a new list
		fd.items[i].ETag += "b"
	}
	if changed := slugs(); asked != 2 || changed == first {
		t.Errorf("a changed deck: asked %d times:\n%s\n%s", asked, first, changed)
	}
}

// A tickets file that cannot be written is a ticket failure, and a ticket
// failure never stops the email: it goes out as a preview.
func TestATicketsFileThatCannotBeWrittenDoesNotStopTheEmail(t *testing.T) {
	dir, _ := setup(t)
	blocked := filepath.Join(dir, "a-file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rep := filepath.Join(dir, "r.json")
	if rc := run(append(outArgs(dir), "--tickets-out", filepath.Join(blocked, "t.json"), "--report-out", rep)); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	txt := read(t, filepath.Join(dir, "s.txt"))
	if !strings.Contains(txt, "Tickets are not filed") || strings.Contains(txt, "with one ticket") {
		t.Errorf("the email promises tickets:\n%s", txt)
	}
	// Stamping afterwards must not promise them either.
	before := read(t, filepath.Join(dir, "s.html"))
	if rc := run([]string{"--stamp-tickets", filepath.Join(dir, "none.json"), "--report-in", rep, "--out", filepath.Join(dir, "s.html"),
		"--text-out", filepath.Join(dir, "s.txt"), "--brief-out", filepath.Join(dir, "b.html")}); rc != exitOK || read(t, filepath.Join(dir, "s.html")) != before {
		t.Errorf("rc = %d, or stamping changed the email", rc)
	}
}
