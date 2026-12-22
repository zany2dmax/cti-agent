package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/jira"
)

// The lanes' side of priority that the Defender tests do not reach: what a
// preview calls a tier, which projects --check looks at, and what --check
// reports about each. Project keys and names are invented.

// captureStderr runs f and returns what it logged.
func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	defer func() { os.Stderr = old }()
	f()
	_ = w.Close()
	os.Stderr = old
	return <-done
}

func TestAPreviewNamesThePriorityOrSaysWhyThereIsNone(t *testing.T) {
	prio = jira.Priorities{High: "High"}
	t.Cleanup(func() { prio = jira.Priorities{} })
	if got := priorityWords(jira.TierNone); got != "none" {
		t.Errorf("no tier: %q", got)
	}
	if got := priorityWords(jira.TierHigh); got != "High" {
		t.Errorf("a mapped tier: %q", got)
	}
	if got := priorityWords(jira.TierCritical); !strings.Contains(got, "JIRA_PRIORITY_CRITICAL") {
		t.Errorf("an unmapped tier does not name its setting: %q", got)
	}
}

func TestPriorityTargetsListEachProjectAndTypeOnce(t *testing.T) {
	// Every lane files into the main project: one target, naming them all.
	one := priorityTargets(config.Config{JiraProjectKey: "SEC", JiraIssueType: "Task"})
	if len(one) != 1 || one[0].project != "SEC" || one[0].issueType != "Task" {
		t.Fatalf("targets: %+v", one)
	}
	for _, lane := range []string{"CVE and AppSec", "Defender", "domains", "VM scan"} {
		if !strings.Contains(one[0].lanes, lane) {
			t.Errorf("lanes %q lack %q", one[0].lanes, lane)
		}
	}

	// A lane with its own project is its own target; case does not split one.
	two := priorityTargets(config.Config{
		JiraProjectKey: "SEC", JiraIssueType: "Task",
		JiraDomainsProject: "INF", JiraDomainsIssueType: "Request",
		JiraVMScanProject: " sec ", JiraVMScanIssueType: "TASK",
	})
	if len(two) != 2 || two[1].project != "INF" || two[1].issueType != "Request" || two[1].lanes != "domains" {
		t.Fatalf("targets: %+v", two)
	}
	if strings.Contains(two[0].lanes, "domains") || !strings.Contains(two[0].lanes, "VM scan") {
		t.Errorf("main target's lanes: %q", two[0].lanes)
	}

	// The same project with another issue type is another create screen.
	if got := priorityTargets(config.Config{JiraProjectKey: "SEC", JiraIssueType: "Task", JiraDefenderIssueType: "Incident"}); len(got) != 2 {
		t.Errorf("targets: %+v", got)
	}
	// Nothing configured, or half of it: nothing to check.
	for _, cfg := range []config.Config{{}, {JiraProjectKey: "SEC"}, {JiraIssueType: "Task"}} {
		if got := priorityTargets(cfg); len(got) != 0 {
			t.Errorf("%+v gave targets %+v", cfg, got)
		}
	}
}

// metaJira answers the two createmeta calls --check makes. fields is the body
// of the create screen; "" answers 500 there.
func metaJira(t *testing.T, fields string) *jira.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/issuetypes"):
			if strings.Contains(r.URL.Path, "/GONE/") {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = io.WriteString(w, `{"issueTypes":[{"id":"10001","name":"Task"}]}`)
		case strings.HasSuffix(r.URL.Path, "/issuetypes/10001"):
			if fields == "" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = io.WriteString(w, fields)
		default:
			t.Errorf("--check made a request it should not: %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	return jira.New(srv.URL, "svc@example.com", "tok")
}

const priorityOnScreen = `{"fields":[
  {"fieldId":"summary","allowedValues":[{"name":"Decoy"}]},
  {"fieldId":"priority","allowedValues":[{"name":"Critical"},{"name":""},{"name":"High"},{"name":"Normal (Low)"}]}]}`

func checkOut(t *testing.T, fields string, cfg config.Config) string {
	t.Helper()
	c := metaJira(t, fields)
	return captureStderr(t, func() { checkPriorities(context.Background(), c, cfg) })
}

func lineWith(out, needle string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, needle) {
			return l
		}
	}
	return ""
}

func TestCheckSaysWhichTiersTheCreateScreenOffers(t *testing.T) {
	out := checkOut(t, priorityOnScreen, config.Config{
		JiraProjectKey: "SEC", JiraIssueType: "Task",
		JiraPriorityCritical: "critical", JiraPriorityHigh: "Urgent", JiraPriorityRaise: true,
	})
	if l := lineWith(out, "raising open tickets"); !strings.Contains(l, " on") || strings.Contains(l, "off") {
		t.Errorf("raise line: %q", l)
	}
	if l := lineWith(out, "offers"); !strings.Contains(l, "Critical, High, Normal (Low)") || strings.Contains(l, "Decoy") {
		t.Errorf("offered priorities (blank names and other fields left out): %q", l)
	}
	if l := lineWith(out, "critical "); !strings.Contains(l, "ok") {
		t.Errorf("a name the screen offers, in another case: %q", l)
	}
	if l := lineWith(out, "high "); !strings.Contains(l, "not offered") {
		t.Errorf("a name the screen does not offer: %q", l)
	}
	for _, tier := range []string{"medium ", "low "} {
		if l := lineWith(out, tier); !strings.Contains(l, "unset") {
			t.Errorf("%s: %q", tier, l)
		}
	}
}

func TestCheckSaysWhenRaisingIsOffAndWhenNothingIsSet(t *testing.T) {
	off := checkOut(t, priorityOnScreen, config.Config{JiraProjectKey: "SEC", JiraIssueType: "Task", JiraPriorityHigh: "High"})
	if l := lineWith(off, "raising open tickets"); !strings.Contains(l, "off") {
		t.Errorf("raise line: %q", l)
	}
	none := checkOut(t, priorityOnScreen, config.Config{JiraProjectKey: "SEC", JiraIssueType: "Task"})
	if !strings.Contains(none, "no JIRA_PRIORITY_* is set") || strings.Contains(none, "raising open tickets") {
		t.Errorf("nothing set:\n%s", none)
	}
}

func TestCheckFlagsAScreenWithNoPriorityOnlyWhenOneIsWanted(t *testing.T) {
	noField := `{"fields":[{"fieldId":"summary"}]}`
	wanted := checkOut(t, noField, config.Config{JiraProjectKey: "SEC", JiraIssueType: "Task", JiraPriorityHigh: "High"})
	if l := lineWith(wanted, "NOT on the create screen"); !strings.Contains(l, "filed without a priority") {
		t.Errorf("a wanted priority the screen lacks is not flagged: %q", l)
	}
	if strings.Contains(wanted, "offers") || strings.Contains(wanted, "unset") {
		t.Errorf("tiers were reported for a screen with no priority:\n%s", wanted)
	}
	unwanted := checkOut(t, noField, config.Config{JiraProjectKey: "SEC", JiraIssueType: "Task"})
	if l := lineWith(unwanted, "NOT on the create screen"); l == "" || strings.Contains(l, "filed without a priority") {
		t.Errorf("nothing is set, so nothing is lost: %q", l)
	}
}

// A project --check cannot read is reported and the next one is still checked.
func TestCheckCarriesOnPastAProjectItCannotRead(t *testing.T) {
	out := checkOut(t, priorityOnScreen, config.Config{
		JiraProjectKey: "GONE", JiraIssueType: "Task",
		JiraDomainsProject: "SEC", JiraDomainsIssueType: "Bug",
		JiraVMScanProject: "INF",
		JiraPriorityHigh:  "High",
	})
	if l := lineWith(out, "GONE / Task"); !strings.Contains(l, "could not list issue types") {
		t.Errorf("unreadable project: %q", l)
	}
	if l := lineWith(out, "SEC / Bug"); l == "" || strings.Contains(l, "create screen") {
		t.Errorf("an issue type the project does not have: %q", l)
	}
	if l := lineWith(out, "INF / Task"); !strings.Contains(l, "on the create screen; offers") {
		t.Errorf("the project after the failures was not checked: %q", l)
	}

	broken := checkOut(t, "", config.Config{JiraProjectKey: "SEC", JiraIssueType: "Task", JiraPriorityHigh: "High"})
	if l := lineWith(broken, "SEC / Task"); !strings.Contains(l, "could not read the create screen") {
		t.Errorf("unreadable create screen: %q", l)
	}
	if strings.Contains(broken, "offers") {
		t.Errorf("tiers were reported for a screen that could not be read:\n%s", broken)
	}
}

func TestAFailedPriorityIsLoggedAndASetOneIsNot(t *testing.T) {
	quiet := captureStderr(t, func() { logPriority(jira.IssueResult{Key: "SEC-1"}) })
	if quiet != "" {
		t.Errorf("no note, but logged: %q", quiet)
	}
	loud := captureStderr(t, func() {
		logPriority(jira.IssueResult{Key: "SEC-1", PriorityNote: "priority High is not offered\nforged line"})
	})
	if !strings.Contains(loud, "WARNING") || !strings.Contains(loud, "SEC-1") || strings.Count(loud, "\n") != 1 {
		t.Errorf("logged: %q", loud)
	}
}
