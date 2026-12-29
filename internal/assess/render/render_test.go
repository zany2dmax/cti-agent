package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/decktest"
	"github.com/zany2dmax/cti-agent/internal/assess/live"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
	"github.com/zany2dmax/cti-agent/internal/assess/validate"
	"github.com/zany2dmax/cti-agent/internal/falcon"
)

// sampleInput is the invented deck, rendered as the lane would on its first
// month. Regenerate the golden files with UPDATE_GOLDEN=1 go test ./internal/assess/render/
// and read the diff before committing it.
func sampleInput(t *testing.T) Input {
	t.Helper()
	slides, err := deck.ReadSlides(decktest.Sample())
	if err != nil {
		t.Fatal(err)
	}
	d := deck.Parse(slides)
	cs, leads := rank.Rank(d)
	return Input{Deck: d, Problems: validate.Check(d), Candidates: cs, Leads: leads, TopN: 5, Live: live.Compare(d, snapshot()),
		FileName: "Example Assessment 2027.01.12.pptx", Assessor: "XA", Org: "Example Org",
		Generated: time.Date(2027, 1, 13, 7, 0, 0, 0, time.UTC),
		Credit:    `Sent by the example fleet`, CreditText: "Sent by the example fleet"}
}

// snapshot is an invented CrowdStrike for the invented deck.
func snapshot() *live.Snapshot {
	return &live.Snapshot{
		Taken: time.Date(2027, 1, 13, 7, 0, 0, 0, time.UTC),
		SaaS: []falcon.SaaSCheck{
			{App: "Directory", Name: "Conditional Access Policy - Enforcing MFA", Status: "Failed", Looked: 9},
			{App: "Directory", Name: "Applications With Directory Management Permissions", Status: "Failed", Affected: 9, Looked: 40},
			{App: "Directory", Name: "Permanent Privileged Role Assignment", Status: "Failed", Affected: 12, Looked: 40},
			{App: "Mail", Name: "Suspicious Inbox Rules", Status: "Stale", Affected: 42, Looked: 90},
			{App: "Mail", Name: "Organization Sharing", Status: "Passed", Looked: 1},
		},
		Vulns:  &falcon.VulnTotals{Open: 9000, CriticalExPRT: 120, CriticalCVSS: 1400, KEV: 60},
		Failed: map[string]string{live.SrcEndpoints: "falcon /discover: HTTP 403: scope <missing>"},
	}
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with UPDATE_GOLDEN=1 to create it)", err)
	}
	if got != string(want) {
		t.Errorf("%s differs from the golden file; rerun with UPDATE_GOLDEN=1 and read the diff.\n--- got ---\n%s", name, got)
	}
}

func TestSummaryTextGolden(t *testing.T) { golden(t, "summary.txt", Text(sampleInput(t))) }

func TestBriefGolden(t *testing.T) { golden(t, "brief.html", Brief(sampleInput(t))) }

func TestSubject(t *testing.T) {
	got := Subject(sampleInput(t))
	want := "Compromise assessment (XA), January 2027: risk MEDIUM, 2 High open, 2 deck problems"
	if got != want {
		t.Errorf("subject = %q", got)
	}
	if BriefName(sampleInput(t)) != "assessment-brief-2027-01.html" {
		t.Errorf("brief name = %q", BriefName(sampleInput(t)))
	}
}

func TestTheBodyHasTheTemplatesSectionsInOrder(t *testing.T) {
	h := HTML(sampleInput(t))
	at := -1
	for _, s := range []string{"XA risk level: MEDIUM", "WHAT CHANGED", "Better", "CHECKED AGAINST CROWDSTRIKE", "does not mean fixed", "POSSIBLE SIGNS OF COMPROMISE",
		"Accounts using known-compromised passwords", "THIS MONTH&#39;S TOP 5 (PREVIEW)", "not filed",
		"Last month&#39;s ten: none (first month)", "Coverage:", "Deck problems:", "Sent by the example fleet"} {
		i := strings.Index(h, s)
		if i < 0 {
			t.Fatalf("the body has no %q", s)
		}
		if i < at {
			t.Errorf("%q is out of order", s)
		}
		at = i
	}
}

func TestNamesAndMarkupFromTheDeckAreNotPassedThrough(t *testing.T) {
	in := sampleInput(t)
	in.Deck.Sections[0].Items[0].Text = `XA observed 3 hosts <script>alert(1)</script> named ‘host-a.example.test’.`
	cs, leads := rank.Rank(in.Deck)
	in.Candidates, in.Leads = cs, leads
	for _, out := range []string{HTML(in), Brief(in)} {
		if strings.Contains(out, "<script>") {
			t.Error("deck text came through unescaped")
		}
	}
	for _, out := range []string{HTML(in), Brief(in), Text(in)} {
		if strings.Contains(out, "host-a") {
			t.Error("a quoted name came through")
		}
	}
	if strings.Contains(Brief(sampleInput(t)), "app-sample-one") {
		t.Error("a quoted name reached the brief")
	}
}

func TestChangesLeaveOutTinyOnesAndKeepAnAreaToTwo(t *testing.T) {
	m := func(name string, from, to int) deck.Metric {
		return deck.Metric{Name: name, Previous: from, Current: to}
	}
	better, worse := Changes(deck.Deck{Areas: []deck.Area{
		{ID: "1", Name: "Tiny", Metrics: []deck.Metric{m("Total", 2, 6)}},
		{ID: "2", Name: "Large", Metrics: []deck.Metric{m("Total", 4000, 4240)}},
		{ID: "3", Name: "Features", Metrics: []deck.Metric{m("A off", 100, 150), m("B off", 100, 140), m("C off", 100, 130)}},
		{ID: "4", Name: "Vulnerabilities", Metrics: []deck.Metric{m("All", 1000000, 900000), m("Apps", 700000, 600000), m("External", 900, 400)}},
	}})
	labels := func(cs []Change) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Label)
		}
		return strings.Join(out, ", ")
	}
	if got := labels(worse); got != "A off, B off, Large" {
		t.Errorf("worse = %s", got)
	}
	if got := labels(better); got != "Apps, External" {
		t.Errorf("better = %s", got)
	}
}

func TestASecondMonthShowsLastMonthsCounts(t *testing.T) {
	in := sampleInput(t)
	prev := in.Deck
	in.Prev = &prev
	if !strings.Contains(Text(in), "(last month 2 High, 4 Medium, 3 Low)") || strings.Contains(Text(in), "first month") {
		t.Errorf("text = %s", Text(in))
	}
}

func TestSectionNamesAreRedactedAndNothingReadIsNotNothingFound(t *testing.T) {
	in := sampleInput(t)
	in.Deck.Sections[len(in.Deck.Sections)-1].Name = "One host HQ-DC01 and jane.roe"
	if b := Brief(in); strings.Contains(b, "HQ-DC01") || strings.Contains(b, "jane.roe") {
		t.Error("a name in a heading reached the brief")
	}
	empty := Input{TopN: 5}
	for _, out := range []string{HTML(empty), Text(empty), Brief(empty)} {
		if strings.Contains(out, "None found in this deck") || !strings.Contains(out, "Not known") {
			t.Error("an unread deck says there are no signs of compromise")
		}
	}
}

func TestCriticalAndHighAreCountedTheSameEverywhere(t *testing.T) {
	in := sampleInput(t)
	in.Deck.Sections[0].Items[0].Severity = deck.Critical
	prev := in.Deck
	in.Prev = &prev
	if !strings.Contains(Subject(in), "2 High or Critical open") || !strings.Contains(Text(in), "Open findings: 2 High or Critical,") ||
		!strings.Contains(HTML(in), "last month 2 High or Critical,") {
		t.Errorf("subject %q", Subject(in))
	}
}

func TestAnUncheckedDeckSaysWhyAndClaimsNothing(t *testing.T) {
	in := sampleInput(t)
	in.Live, in.LiveWhy = nil, "no CrowdStrike API client is stored on this host"
	for name, out := range map[string]string{"html": HTML(in), "text": Text(in), "brief": Brief(in)} {
		if !strings.Contains(out, "not checked against CrowdStrike: no CrowdStrike API client is stored on this host") {
			t.Errorf("%s does not say why the numbers were not checked", name)
		}
		if strings.Contains(out, "still open") || strings.Contains(out, "unchanged") {
			t.Errorf("%s claims a comparison that was not made", name)
		}
	}
}

func TestAFailedSourceIsNamedAndEscaped(t *testing.T) {
	in := sampleInput(t)
	for name, out := range map[string]string{"html": HTML(in), "brief": Brief(in)} {
		if !strings.Contains(out, "Could not be read: Endpoints") || strings.Contains(out, "<missing>") {
			t.Errorf("%s: the failed source is missing or not escaped", name)
		}
	}
}
