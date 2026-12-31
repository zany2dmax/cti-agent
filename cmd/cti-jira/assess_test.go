package main

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	asticket "github.com/zany2dmax/cti-agent/internal/assess/ticket"
	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/jira"
)

// assessMatch answers an assessment search: the action's own label, open or
// closed, as the real query does.
func (fj *defJira) assessMatch(is map[string]any, jql string) bool {
	for _, l := range is["fields"].(map[string]any)["labels"].([]string) {
		if strings.HasPrefix(l, assessLabel+"-") && strings.Contains(jql, `labels = "`+l+`"`) {
			return true
		}
	}
	return false
}

func assessFile(deck, count string) asticket.File {
	return asticket.File{Schema: asticket.Schema, Generated: time.Date(2099, 1, 13, 9, 0, 0, 0, time.UTC),
		Month: "January 2099", Deck: deck, Assessor: "XA", ByAI: true,
		DeckURL: "https://example.sharepoint.com/sites/x/Deck%20One.pptx?web=1",
		Actions: []asticket.Action{
			{Slug: "mfa", Place: 1, Title: "Enforce MFA", Why: "No policy|{color:red}covers everyone", Severity: "High",
				Findings: []asticket.Finding{{ID: "2a.a", Severity: "High", Text: "No policy enforces MFA", Count: count, Change: "up 2", Now: "still open"}},
				Advice:   []string{"Require MFA for *all* users"}},
			{Slug: "inbox", Place: 2, Title: "Review inbox rules", Severity: "Low", Lead: true,
				Findings: []asticket.Finding{{ID: "3a.a", Severity: "Low", Text: "Suspicious inbox rules", Count: "42", Now: "not measured"}}},
		}}
}

func runAssess(t *testing.T, c *jira.Client, cfg config.Config, tf asticket.File, forReal bool) asticket.Refs {
	t.Helper()
	dir := t.TempDir()
	in, out := filepath.Join(dir, "tickets.json"), filepath.Join(dir, "refs.json")
	if err := asticket.Write(in, tf); err != nil {
		t.Fatal(err)
	}
	if rc := doAssessTickets(context.Background(), c, cfg, in, forReal, time.Now(), out); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	r, err := asticket.ReadRefs(out)
	if err != nil {
		t.Fatalf("refs: %v", err)
	}
	if len(r.Actions) != len(tf.Actions) {
		t.Fatalf("%d refs for %d actions", len(r.Actions), len(tf.Actions))
	}
	return *r
}

func TestAssessFilesEachActionOnceInTheRemediationQueue(t *testing.T) {
	fj, c := newDefJira(t)
	tf := assessFile("2099-01-12", "9")

	if r := runAssess(t, c, testCfg, tf, false); r.Actions["mfa"].Action != "would-create" || len(fj.created) != 0 {
		t.Fatalf("a dry run filed %d: %+v", len(fj.created), r)
	}
	r := runAssess(t, c, testCfg, tf, true)
	if len(fj.created) != 2 {
		t.Fatalf("%d filed", len(fj.created))
	}
	for slug, ref := range r.Actions {
		if ref.Action != "created" || ref.Key == "" || ref.URL == "" {
			t.Errorf("%s: %+v", slug, ref)
			continue
		}
		labels := fj.issues[ref.Key]["fields"].(map[string]any)["labels"].([]string)
		for _, want := range []string{"cti-agent", "cti-assess", "cti-assess-" + slug, "Security-Remediation"} {
			if !slices.Contains(labels, want) {
				t.Errorf("%s has labels %v, not %s", ref.Key, labels, want)
			}
		}
	}
	body := fj.created[0]["description"].(string)
	for _, want := range []string{"2a.a", "|Deck%20One.pptx"[1:], "[Open the full assessment deck in SharePoint|https://example.sharepoint.com/", "never closes"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in\n%s", want, body)
		}
	}
	for _, bad := range []string{"{color:red}", "*all*"} {
		if strings.Contains(body, bad) {
			t.Errorf("unescaped %q in\n%s", bad, body)
		}
	}
	// A sign of compromise the assessor rated Low is still High.
	if p := defPriority(fj, r.Actions["inbox"].Key); p != defPriority(fj, r.Actions["mfa"].Key) {
		t.Errorf("the lead's priority is %q", p)
	}

	// The same deck again: nothing.
	if r := runAssess(t, c, testCfg, tf, true); r.Actions["mfa"].Action != "unchanged" || len(fj.created) != 2 || len(fj.comments) != 0 {
		t.Errorf("a repeat: %+v, %d filed, comments %v", r, len(fj.created), fj.comments)
	}
	// The next deck: one comment each, no second ticket.
	r = runAssess(t, c, testCfg, assessFile("2099-02-12", "11"), true)
	if k := r.Actions["mfa"].Key; r.Actions["mfa"].Action != "commented" || len(fj.created) != 2 || len(fj.comments[k]) != 1 {
		t.Errorf("next month: %+v, %d filed, comments %v", r, len(fj.created), fj.comments)
	}
}

func TestAssessRespectsAClosedTicketUntilTheNextDeck(t *testing.T) {
	fj, c := newDefJira(t)
	tf := assessFile("2099-01-12", "9")
	first := runAssess(t, c, testCfg, tf, true).Actions["mfa"].Key
	fj.issues[first]["fields"].(map[string]any)["status"] = map[string]any{"name": "Done", "statusCategory": map[string]any{"key": "done"}}

	tf.Actions[0].Findings[0].Count = "10" // the same deck, corrected
	if r := runAssess(t, c, testCfg, tf, true).Actions["mfa"]; r.Action != "resolved-earlier" || r.Key != first || len(fj.created) != 2 {
		t.Errorf("closed since this deck: %+v, %d filed", r, len(fj.created))
	}
	r := runAssess(t, c, testCfg, assessFile("2099-02-12", "9"), true).Actions["mfa"]
	if r.Action != "created" || r.Key == first || len(fj.links) != 1 || !strings.Contains(fj.links[0], first) {
		t.Errorf("a later deck: %+v, links %v", r, fj.links)
	}
}

func TestAssessGateAndOneFailure(t *testing.T) {
	fj, c := newDefJira(t)
	cfg := testCfg
	cfg.JiraAllowCreate = ""
	if r := runAssess(t, c, cfg, assessFile("2099-01-12", "9"), true); r.Actions["mfa"].Action != "gate-closed" || len(fj.created) != 0 {
		t.Errorf("the closed gate let %d through: %+v", len(fj.created), r)
	}
	fj.refuse = "Enforce MFA"
	r := runAssess(t, c, testCfg, assessFile("2099-01-12", "9"), true)
	if r.Actions["mfa"].Action != "error" || r.Actions["inbox"].Action != "created" {
		t.Errorf("one refusal: %+v", r)
	}
}

func TestAssessLeavesATicketItCannotReadAlone(t *testing.T) {
	fj, c := newDefJira(t)
	key := runAssess(t, c, testCfg, assessFile("2099-01-12", "9"), true).Actions["mfa"].Key
	for k := range fj.props {
		if strings.HasPrefix(k, key) && !strings.Contains(k, "priority") {
			fj.props[k] = []byte(`"not an object"`)
		}
	}
	r := runAssess(t, c, testCfg, assessFile("2099-02-12", "9"), true)
	if r.Actions["mfa"].Action != "error" || len(fj.comments[key]) != 0 || len(fj.created) != 2 {
		t.Errorf("%+v, comments %v", r, fj.comments)
	}
}

func TestAssessTicketsAreListedByTheFollowUp(t *testing.T) {
	_, c := newFakeJira(t, map[string]any{"key": "SEC-90", "fields": map[string]any{
		"summary": "Compromise assessment: Enforce MFA",
		"status":  map[string]any{"name": "To Do", "statusCategory": map[string]any{"key": "new"}},
		"labels":  []string{"cti-agent", assessLabel, "cti-assess-mfa"}}})
	sc := &scanner{}
	refs := followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	if r, ok := refs["assess:SEC-90"]; !ok || r.Kind != assessRefKind || r.CVE != "Compromise assessment" {
		t.Errorf("assessment ticket: %+v (present %v)", r, ok)
	}
	if len(sc.calls) != 0 {
		t.Errorf("the scanner was asked about an assessment ticket: %v", sc.calls)
	}
	if k := ticketKind([]string{"cti-agent", assessLabel}); k != "assessment" {
		t.Errorf("--list kind %q", k)
	}
}
