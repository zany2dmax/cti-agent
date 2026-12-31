package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/defender"
	"github.com/zany2dmax/cti-agent/internal/jira"
)

// Invented IDs only: this repository is public.
const (
	defAlertA = "/subscriptions/11111111-2222-3333-4444-555555555555/resourcegroups/rg-web/providers/microsoft.security/locations/eastus/alerts/2517000000000000001_a"
	defAlertB = "/subscriptions/11111111-2222-3333-4444-555555555555/resourcegroups/rg-web/providers/microsoft.security/locations/eastus/alerts/2517000000000000002_b"
	defGroup  = "0123456789abcdef-20261227"
)

func defAlertGroup(open bool, statuses ...string) defender.AlertGroup {
	g := defender.AlertGroup{Key: defGroup, Host: "vm-web-01", Open: open, Hash: strings.Join(statuses, ","),
		Facts: [][2]string{{"On an attack path", "YES: High risk attack path"}, {"Resource ID", "/subscriptions/x"}}}
	ids := []string{defAlertA, defAlertB}
	allDismissed := !open
	for i, st := range statuses {
		g.Alerts = append(g.Alerts, defender.TicketAlert{ID: ids[i], Title: "Potential SQL Injection", Severity: "High", Status: st,
			Description: "A *possible* injection.", Entities: []string{"ip 198[.]51[.]100[.]23"},
			Remediation: []string{"Use parameterized queries."}, Portal: "https://portal.azure.com/#blade/x"})
		if st != defender.AlertDismissed {
			allDismissed = false
		}
	}
	g.Dismissed = allDismissed
	return g
}

func defAlertFile(t *testing.T, gs ...defender.AlertGroup) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "alert-tickets.json")
	tf := defender.AlertTicketsFile{Schema: defender.AlertTicketsSchema, Generated: time.Now().UTC(), Groups: gs}
	if err := defender.WriteAlertTickets(p, tf); err != nil {
		t.Fatal(err)
	}
	return p
}

func runDefAlerts(t *testing.T, c *jira.Client, cfgOver func(*config.Config), path string, forReal bool) *defender.AlertTicketRefs {
	t.Helper()
	cfg := testCfg
	if cfgOver != nil {
		cfgOver(&cfg)
	}
	ref := filepath.Join(t.TempDir(), "refs.json")
	if rc := doDefenderAlerts(context.Background(), c, cfg, path, forReal, time.Now(), ref); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	r, err := defender.ReadAlertRefs(ref)
	if err != nil {
		t.Fatalf("refs: %v", err)
	}
	return r
}

func TestPlanDefenderAlert(t *testing.T) {
	is := &jira.Issue{Key: "SEC-1"}
	open, closed := defAlertGroup(true, "Active"), defAlertGroup(false, "Resolved")
	for _, tc := range []struct {
		name string
		is   *jira.Issue
		prev defenderAlertState
		g    defender.AlertGroup
		want alertPlan
	}{
		{"new", nil, defenderAlertState{}, open, alCreate},
		{"unchanged", is, defenderAlertState{Hash: open.Hash}, open, alNothing},
		{"changed", is, defenderAlertState{Hash: "old"}, open, alComment},
		{"all closed", is, defenderAlertState{Hash: open.Hash}, closed, alClose},
		{"all closed, told", is, defenderAlertState{Closed: true}, closed, alNothing},
		{"all closed, no ticket", nil, defenderAlertState{}, closed, alNothing},
	} {
		if got, _ := planDefenderAlert(tc.is, tc.prev, tc.g); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// File, comment when a second alert arrives, close when both are resolved.
func TestDefenderAlertLifecycle(t *testing.T) {
	fj, c := newDefJira(t)
	allowClose := func(cfg *config.Config) { cfg.JiraAllowClose, cfg.JiraCloseTransition = "SEC", "Done" }

	r := runDefAlerts(t, c, allowClose, defAlertFile(t, defAlertGroup(true, "Active")), true)
	if r.Groups[defGroup].Action != "created" || len(fj.created) != 1 {
		t.Fatalf("first run: %+v", r.Groups)
	}
	f := fj.created[0]
	if s := f["summary"].(string); !strings.HasPrefix(s, "URGENT Defender alert: Potential SQL Injection on vm-web-01") {
		t.Errorf("summary %q", s)
	}
	labels := f["labels"].([]any)
	if !containsAny(labels, "cti-defender-alert-"+defGroup) || !containsAny(labels, defenderUrgentLabel) ||
		!containsAny(labels, jira.RemediationLabel) {
		t.Errorf("labels %v", labels)
	}
	if d := f["description"].(string); !strings.Contains(d, "Use parameterized queries.") || !strings.Contains(d, `\*possible\*`) {
		t.Errorf("description:\n%s", d)
	}
	key := r.Groups[defGroup].Key

	// Unchanged: nothing.
	if r = runDefAlerts(t, c, allowClose, defAlertFile(t, defAlertGroup(true, "Active")), true); r.Groups[defGroup].Action != "unchanged" {
		t.Fatalf("repeat: %+v", r.Groups)
	}
	// A second alert on the resource: one comment.
	if r = runDefAlerts(t, c, allowClose, defAlertFile(t, defAlertGroup(true, "Active", "Active")), true); r.Groups[defGroup].Action != "commented" {
		t.Fatalf("second alert: %+v", r.Groups)
	}
	if len(fj.comments[key]) != 1 {
		t.Fatalf("comments %v", fj.comments[key])
	}
	// Both resolved: closed with Done and a comment, in one request.
	r = runDefAlerts(t, c, allowClose, defAlertFile(t, defAlertGroup(false, "Resolved", "Resolved")), true)
	if r.Groups[defGroup].Action != "closed" {
		t.Fatalf("resolved: %+v", r.Groups)
	}
	if body := fj.closes[key]; !strings.Contains(body, `"id":"31"`) || !strings.Contains(body, `"Done"`) || !strings.Contains(body, "Resolved") {
		t.Errorf("close request %s", body)
	}
	// Closed now: the next run finds no open ticket and does nothing.
	if r = runDefAlerts(t, c, allowClose, defAlertFile(t, defAlertGroup(false, "Resolved", "Resolved")), true); r.Groups[defGroup].Action != "none" {
		t.Fatalf("after close: %+v", r.Groups)
	}
}

// All dismissed closes through the dismiss transition when one is set.
func TestDefenderAlertDismissedUsesItsOwnClose(t *testing.T) {
	fj, c := newDefJira(t)
	cfgDis := func(cfg *config.Config) {
		cfg.JiraAllowClose = "SEC"
		cfg.JiraCloseTransition = "Done"
		cfg.JiraDefenderDismissTransition = "Won't Do"
	}
	r := runDefAlerts(t, c, cfgDis, defAlertFile(t, defAlertGroup(true, "Active")), true)
	key := r.Groups[defGroup].Key
	runDefAlerts(t, c, cfgDis, defAlertFile(t, defAlertGroup(false, "Dismissed")), true)
	if body := fj.closes[key]; !strings.Contains(body, `"id":"41"`) || !strings.Contains(body, "false positive") {
		t.Errorf("dismissed close %s", body)
	}
}

// With the close gate shut: one comment, then nothing; the ticket stays open.
func TestDefenderAlertCloseGateShutCommentsOnce(t *testing.T) {
	fj, c := newDefJira(t)
	cfgShut := func(cfg *config.Config) { cfg.JiraCloseTransition = "Done" }
	r := runDefAlerts(t, c, cfgShut, defAlertFile(t, defAlertGroup(true, "Active")), true)
	key := r.Groups[defGroup].Key
	for i := 0; i < 2; i++ {
		runDefAlerts(t, c, cfgShut, defAlertFile(t, defAlertGroup(false, "Resolved")), true)
	}
	if len(fj.closes) != 0 {
		t.Error("a ticket was closed with the close gate shut")
	}
	if len(fj.comments[key]) != 1 || !strings.Contains(fj.comments[key][0], "JIRA_ALLOW_CLOSE") {
		t.Errorf("comments %v", fj.comments[key])
	}
}

func TestDefenderAlertDryRunWritesNothing(t *testing.T) {
	fj, c := newDefJira(t)
	r := runDefAlerts(t, c, nil, defAlertFile(t, defAlertGroup(true, "Active")), false)
	if r.Groups[defGroup].Action != "would-create" || len(fj.created) != 0 {
		t.Fatalf("dry run: %+v, created %d", r.Groups, len(fj.created))
	}
}

// A group with more alerts than the file lists says so, in the summary's
// count and in the body.
func TestDefenderAlertTicketCountsUnlistedAlerts(t *testing.T) {
	g := defAlertGroup(true, "Dismissed", "Dismissed")
	if strings.Contains(defenderAlertBody(g, time.Now()), "not listed here") {
		t.Error("a fully listed group claims unlisted alerts")
	}
	g.More = 3
	if s := defenderAlertSummary(g); !strings.Contains(s, "5 alerts") {
		t.Errorf("summary %q", s)
	}
	if b := defenderAlertBody(g, time.Now()); !strings.Contains(b, "3 more alerts on this resource are not listed here") {
		t.Errorf("body:\n%s", b)
	}
}
