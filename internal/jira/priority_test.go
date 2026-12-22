package jira

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Invented CVEs and keys only: this repository is public.

var crNames = Priorities{Critical: "Critical", High: "High", Medium: "Medium", Low: "Normal (Low)", Raise: true}

func TestCVETier(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    Finding
		want Tier
	}{
		{"KEV alone", Finding{CVE: "CVE-2099-0001", KEV: true, Severity: 3, CVSS: "5.0"}, TierCritical},
		{"CVSS 9.0 is critical", Finding{CVSS: "9.0", Severity: 4}, TierCritical},
		{"CVSS 8.9 is high", Finding{CVSS: "8.9"}, TierHigh},
		{"CVSS 7.0 is high", Finding{CVSS: "7.0"}, TierHigh},
		{"CVSS 4.0 is medium", Finding{CVSS: "4.0"}, TierMedium},
		{"CVSS 3.9 is low", Finding{CVSS: "3.9"}, TierLow},
		{"QDS 90 alone is critical", Finding{QDS: 90, CVSS: "6.1"}, TierCritical},
		{"QDS 89 is high", Finding{QDS: 89}, TierHigh},
		{"QDS 40 is medium", Finding{QDS: 40}, TierMedium},
		{"Sev5 below CVSS 7 is high", Finding{Severity: 5, CVSS: "6.5"}, TierHigh},
		{"Sev5 with CVSS 9.8 is critical", Finding{Severity: 5, CVSS: "9.8"}, TierCritical},
		{"no CVSS, nothing else", Finding{CVSS: "n/a", Severity: 2}, TierLow},
		{"the setup test finding", Finding{CVE: "CVE-1900-00000", Severity: 1, CVSS: "0.0"}, TierLow},
	} {
		got, why := CVETier(tc.f)
		if got != tc.want {
			t.Errorf("%s: %s (%s), want %s", tc.name, got, why, tc.want)
		}
		if why == "" {
			t.Errorf("%s: no reason", tc.name)
		}
	}
	if _, why := CVETier(Finding{KEV: true, CVSS: "9.8"}); !strings.Contains(why, "KEV") {
		t.Errorf("KEV should be the reason it gives first, got %q", why)
	}
}

func TestDefenderTier(t *testing.T) {
	for _, tc := range []struct {
		risk   string
		urgent bool
		want   Tier
	}{
		{"Critical", false, TierCritical}, {"high", false, TierHigh}, {" Medium ", false, TierMedium},
		{"Low", false, TierLow}, {"Low", true, TierCritical}, {"", false, TierNone},
	} {
		if got, _ := DefenderTier(tc.risk, tc.urgent); got != tc.want {
			t.Errorf("%q urgent=%v: %s, want %s", tc.risk, tc.urgent, got, tc.want)
		}
	}
}

func TestWASTier(t *testing.T) {
	for _, tc := range []struct {
		confirmed, potential int
		want                 Tier
	}{
		{5, 0, TierCritical}, {4, 0, TierHigh}, {3, 0, TierMedium}, {2, 0, TierLow}, {1, 0, TierLow},
		{0, 5, TierHigh},   // potential only: one tier lower
		{0, 4, TierMedium}, // potential only: one tier lower
		{3, 5, TierHigh},   // the potential Urgent outranks the confirmed Serious
		{5, 5, TierCritical},
		{0, 0, TierNone},
	} {
		if got, _ := WASTier(tc.confirmed, tc.potential); got != tc.want {
			t.Errorf("confirmed %d potential %d: %s, want %s", tc.confirmed, tc.potential, got, tc.want)
		}
	}
}

func TestTierOfAndName(t *testing.T) {
	if got := crNames.TierOf("normal (low)"); got != TierLow {
		t.Errorf("TierOf ignores case: %s", got)
	}
	if got := crNames.TierOf("Blocker"); got != TierNone {
		t.Errorf("a name outside the mapping: %s", got)
	}
	if (Priorities{}).Any() || !crNames.Any() {
		t.Error("Any")
	}
	if n := (Priorities{High: " High "}).Name(TierHigh); n != "High" {
		t.Errorf("Name trims: %q", n)
	}
	if TierLow.Lower() != TierLow || TierCritical.Lower() != TierHigh || TierNone.Lower() != TierNone {
		t.Error("Lower")
	}
}

func TestPlanRaise(t *testing.T) {
	fleetSetHigh := PriorityState{Set: "High"}
	off := crNames
	off.Raise = false
	for _, tc := range []struct {
		name    string
		p       Priorities
		current string
		st      PriorityState
		found   bool
		want    Tier
		kind    RaiseKind
		to      string
	}{
		{"fleet set it, finding got worse", crNames, "High", fleetSetHigh, true, TierCritical, RaiseSet, "Critical"},
		{"never lower", crNames, "Critical", PriorityState{Set: "Critical"}, true, TierLow, RaiseNothing, ""},
		{"same tier", crNames, "High", fleetSetHigh, true, TierHigh, RaiseNothing, ""},
		{"a person raised it already", crNames, "Critical", fleetSetHigh, true, TierCritical, RaiseNothing, ""},
		{"a person lowered it", crNames, "Medium", fleetSetHigh, true, TierCritical, RaiseNote, "Critical"},
		{"already said so", crNames, "Medium", PriorityState{Set: "High", Noted: "Critical"}, true, TierCritical, RaiseNothing, ""},
		{"said so for a lower tier", crNames, "Medium", PriorityState{Set: "High", Noted: "High"}, true, TierCritical, RaiseNote, "Critical"},
		{"no record: older ticket", crNames, "Normal (Low)", PriorityState{}, false, TierCritical, RaiseNothing, ""},
		{"raising off", off, "High", fleetSetHigh, true, TierCritical, RaiseNothing, ""},
		{"tier has no name", Priorities{High: "High", Raise: true}, "High", fleetSetHigh, true, TierCritical, RaiseNothing, ""},
		{"case ignored", crNames, "high", fleetSetHigh, true, TierCritical, RaiseSet, "Critical"},
		// The follow-up, which does not know KEV, rates lower than the
		// morning pass that noted Critical: no second, lower note.
		{"noted higher than now wanted", crNames, "Medium", PriorityState{Set: "High", Noted: "Critical"}, true, TierHigh, RaiseNothing, ""},
		// JIRA_PRIORITY_HIGH was "Highest" when the ticket was filed.
		{"recorded name no longer mapped", crNames, "Highest", PriorityState{Set: "Highest"}, true, TierHigh, RaiseNothing, ""},
		{"a person set a name outside the mapping", crNames, "Blocker", fleetSetHigh, true, TierCritical, RaiseNothing, ""},
		{"priority not readable", crNames, "", fleetSetHigh, true, TierCritical, RaiseNothing, ""},
	} {
		got := PlanRaise(tc.p, tc.current, tc.st, tc.found, tc.want)
		if got.Kind != tc.kind || got.To != tc.to {
			t.Errorf("%s: %+v, want %s %q", tc.name, got, tc.kind, tc.to)
		}
	}
	if crNames.NeedsLook("Critical", TierCritical) || !crNames.NeedsLook("High", TierCritical) {
		t.Error("NeedsLook")
	}
}

// priorityJira records creates and property writes, and refuses a create
// that carries a priority when refuse is set.
type priorityJira struct {
	mu      sync.Mutex
	refuse  bool
	creates []map[string]any
	props   map[string]string
}

func newPriorityJira(t *testing.T, refuse bool) (*priorityJira, *Client) {
	t.Helper()
	fj := &priorityJira{refuse: refuse, props: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fj.mu.Lock()
		defer fj.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue":
			var req struct {
				Fields map[string]any `json:"fields"`
			}
			_ = json.Unmarshal(body, &req)
			fj.creates = append(fj.creates, req.Fields)
			if _, has := req.Fields["priority"]; has && fj.refuse {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"errorMessages":[],"errors":{"priority":"Field 'priority' cannot be set. It is not on the appropriate screen, or unknown."}}`)
				return
			}
			_, _ = io.WriteString(w, `{"key":"TEST-7","id":"10007"}`)
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/properties/"):
			fj.props[r.URL.Path] = string(body)
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return fj, New(srv.URL, "fleet@example.com", "token")
}

func TestCreateIssueSetsAndRecordsPriority(t *testing.T) {
	fj, c := newPriorityJira(t, false)
	res, err := c.CreateIssue(context.Background(), IssueRequest{ProjectKey: "TEST", IssueType: "Task",
		Summary: "s", Description: "d", Priority: "Critical"})
	if err != nil || res.Key != "TEST-7" || res.PriorityNote != "" {
		t.Fatalf("res %+v err %v", res, err)
	}
	if p, _ := fj.creates[0]["priority"].(map[string]any); p["name"] != "Critical" {
		t.Errorf("priority sent: %v", fj.creates[0]["priority"])
	}
	rec := fj.props["/rest/api/2/issue/TEST-7/properties/"+PriorityPropKey]
	var st PriorityState
	if err := json.Unmarshal([]byte(rec), &st); err != nil || st.Set != "Critical" {
		t.Errorf("record %q (%v)", rec, err)
	}
}

func TestCreateIssueWithoutPrioritySendsNone(t *testing.T) {
	fj, c := newPriorityJira(t, false)
	if _, err := c.CreateIssue(context.Background(), IssueRequest{ProjectKey: "TEST", IssueType: "Task", Summary: "s"}); err != nil {
		t.Fatal(err)
	}
	if _, has := fj.creates[0]["priority"]; has || len(fj.props) != 0 {
		t.Errorf("no priority asked for, but sent %v / recorded %v", fj.creates[0]["priority"], fj.props)
	}
}

// A refused priority never costs the ticket: it is filed again without one,
// once, and the result says so.
func TestCreateIssueRefusedPriorityFilesWithout(t *testing.T) {
	fj, c := newPriorityJira(t, true)
	res, err := c.CreateIssue(context.Background(), IssueRequest{ProjectKey: "TEST", IssueType: "Task",
		Summary: "s", Priority: "Highest"})
	if err != nil || res.Key != "TEST-7" {
		t.Fatalf("res %+v err %v", res, err)
	}
	if len(fj.creates) != 2 {
		t.Fatalf("%d creates, want 2", len(fj.creates))
	}
	if _, has := fj.creates[1]["priority"]; has {
		t.Error("the retry still carried the priority")
	}
	if !strings.Contains(res.PriorityNote, "Highest") || len(fj.props) != 0 {
		t.Errorf("note %q, props %v", res.PriorityNote, fj.props)
	}
}

func TestRefusedPriorityOnlyForThePriorityField(t *testing.T) {
	if refusedPriority(&StatusError{Code: 400, Err: io.EOF, Fields: []string{"components"}}) {
		t.Error("a components error is not a priority error")
	}
	if refusedPriority(&StatusError{Code: 500, Err: io.EOF, Fields: []string{"priority"}}) {
		t.Error("a 5xx may have created the issue: never retried")
	}
	if !refusedPriority(&StatusError{Code: 400, Err: io.EOF, Fields: []string{"priority"}}) {
		t.Error("a 400 naming priority")
	}
}
