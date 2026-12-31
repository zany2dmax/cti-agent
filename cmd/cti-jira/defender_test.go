package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/defender"
	"github.com/zany2dmax/cti-agent/internal/jira"
)

// Invented IDs only: this repository is public.
const (
	defPathA = "aaaaaaaa-0000-5000-8000-000000000001"
	defPathB = "aaaaaaaa-0000-5000-8000-000000000002"
)

// defJira is a Jira that keeps issues, comments and raw properties, and
// answers a search with the open issues carrying the label it names.
type defJira struct {
	mu       sync.Mutex
	next     int
	issues   map[string]map[string]any
	props    map[string]json.RawMessage
	comments map[string][]string
	created  []map[string]any
	searches []string
	closes   map[string]string // key: the transition request body
	links    []string
	refuse   string // a create whose summary holds this fails
}

func newDefJira(t *testing.T) (*defJira, *jira.Client) {
	t.Helper()
	fj := &defJira{next: 100, issues: map[string]map[string]any{}, props: map[string]json.RawMessage{},
		comments: map[string][]string{}, closes: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fj.mu.Lock()
		defer fj.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		p := r.URL.Path
		key := strings.Split(strings.TrimPrefix(p, "/rest/api/2/issue/"), "/")[0]
		switch {
		case r.Method == http.MethodPost && p == "/rest/api/3/search/jql":
			var q struct {
				JQL string `json:"jql"`
			}
			_ = json.Unmarshal(body, &q)
			fj.searches = append(fj.searches, q.JQL)
			var out []map[string]any
			for _, is := range fj.issues {
				if fj.assessMatch(is, q.JQL) {
					out = append(out, is)
					continue
				}
				if is["fields"].(map[string]any)["status"].(map[string]any)["statusCategory"].(map[string]any)["key"] == "done" {
					continue
				}
				for _, l := range is["fields"].(map[string]any)["labels"].([]string) {
					if strings.Contains(q.JQL, `labels = "`+l+`"`) && strings.HasPrefix(l, defenderLabel+"-") {
						out = append(out, is)
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"issues": out, "isLast": true})
		case r.Method == http.MethodPost && p == "/rest/api/2/issue":
			var req struct {
				Fields map[string]any `json:"fields"`
			}
			_ = json.Unmarshal(body, &req)
			if fj.refuse != "" && strings.Contains(req.Fields["summary"].(string), fj.refuse) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fj.created = append(fj.created, req.Fields)
			fj.next++
			k := "SEC-" + itoaDef(fj.next)
			var labels []string
			for _, l := range req.Fields["labels"].([]any) {
				labels = append(labels, l.(string))
			}
			fj.issues[k] = map[string]any{"key": k, "fields": map[string]any{
				"summary": req.Fields["summary"], "labels": labels, "priority": req.Fields["priority"],
				"status": map[string]any{"name": "To Do", "statusCategory": map[string]any{"key": "new"}}}}
			_ = json.NewEncoder(w).Encode(map[string]any{"key": k})
		case p == "/rest/api/2/issueLink":
			fj.links = append(fj.links, string(body))
			w.WriteHeader(http.StatusCreated)
		case strings.HasSuffix(p, "/transitions") && r.Method == http.MethodGet:
			// Two ways to a done status, as many Jira projects have.
			_, _ = io.WriteString(w, `{"transitions": [
			 {"id": "31", "name": "Done", "to": {"name": "Done", "statusCategory": {"key": "done"}}, "fields": {"resolution": {"required": true}}},
			 {"id": "41", "name": "Won't Do", "to": {"name": "Won't Do", "statusCategory": {"key": "done"}}, "fields": {}}]}`)
		case strings.HasSuffix(p, "/transitions") && r.Method == http.MethodPost:
			fj.closes[key] = string(body)
			fj.issues[key]["fields"].(map[string]any)["status"] = map[string]any{"name": "Done", "statusCategory": map[string]any{"key": "done"}}
			w.WriteHeader(http.StatusNoContent)
		case strings.Contains(p, "/properties/"):
			// Kept per issue AND property: the lane's state and the
			// fleet's priority record are two properties on one ticket.
			pk := key
			if name := p[strings.LastIndex(p, "/")+1:]; name != defenderPropKey && name != defenderAlertPropKey {
				pk = key + "|" + name
			}
			if r.Method == http.MethodGet {
				v, ok := fj.props[pk]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"key": defenderPropKey, "value": v})
				return
			}
			fj.props[pk] = json.RawMessage(body)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && strings.HasPrefix(p, "/rest/api/2/issue/"):
			var req struct {
				Fields map[string]any `json:"fields"`
			}
			_ = json.Unmarshal(body, &req)
			fj.issues[key]["fields"].(map[string]any)["priority"] = req.Fields["priority"]
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(p, "/comment"):
			var c struct {
				Body string `json:"body"`
			}
			_ = json.Unmarshal(body, &c)
			fj.comments[key] = append(fj.comments[key], c.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, p)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return fj, jira.New(srv.URL, "fleet@example.com", "token")
}

func itoaDef(i int) string { b, _ := json.Marshal(i); return string(b) }

func defPath(id, hash string, kev ...string) defender.TicketPath {
	return defender.TicketPath{
		ID: id, Host: "VM-WEB-01", Headline: "VM-WEB-01 is internet-exposed (RDP 3389/TCP open to any address)",
		Risk: "High", Urgent: len(kev) > 0, KEV: kev, Hash: hash,
		Facts:    [][2]string{{"Exposure", "RDP 3389/TCP open to any address"}, {"Owner", "team|*bold*"}},
		Software: []string{"ExampleViewer 1.2: 3 CVEs, max CVSS 9.8, fixed in 1.3"},
		Portal:   "https://portal.azure.com/#view/x/attackPathId/" + id,
	}
}

func defFile(t *testing.T, tf defender.TicketsFile) string {
	t.Helper()
	tf.Schema = defender.TicketsSchema
	tf.Generated = time.Date(2099, 1, 10, 8, 40, 0, 0, time.UTC)
	p := filepath.Join(t.TempDir(), "tickets.json")
	if err := defender.WriteTickets(p, tf); err != nil {
		t.Fatal(err)
	}
	return p
}

func runDef(t *testing.T, c *jira.Client, path string, forReal bool) *defender.TicketRefs {
	t.Helper()
	ref := filepath.Join(t.TempDir(), "refs.json")
	if rc := doDefenderPaths(context.Background(), c, testCfg, path, forReal, time.Now(), ref); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	r, err := defender.ReadRefs(ref)
	if err != nil {
		t.Fatalf("refs: %v", err)
	}
	return r
}

func TestPlanDefender(t *testing.T) {
	open := &jira.Issue{Key: "SEC-1"}
	for _, tc := range []struct {
		name   string
		open   *jira.Issue
		prev   defenderTicketState
		closed bool
		hash   string
		want   defenderPlan
	}{
		{"new path", nil, defenderTicketState{}, false, "h1", defCreate},
		{"same facts", open, defenderTicketState{Hash: "h1"}, false, "h1", defNothing},
		{"worse", open, defenderTicketState{Hash: "h1"}, false, "h2", defUpdate},
		{"back after closed", open, defenderTicketState{Hash: "h1", Closed: true}, false, "h1", defUpdate},
		{"closed, ticket open", open, defenderTicketState{Hash: "h1"}, true, "", defClosed},
		{"closed, already said", open, defenderTicketState{Hash: "h1", Closed: true}, true, "", defNothing},
		{"closed, no ticket", nil, defenderTicketState{}, true, "", defNothing},
	} {
		if got, _ := planDefender(tc.open, tc.prev, tc.closed, tc.hash); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// A new path is filed once, URGENT when a CVE on it is on KEV; the next run
// with the same facts is quiet; a change comments; a close comments once and
// never closes the ticket.
func TestDefenderTicketLifecycle(t *testing.T) {
	fj, c := newDefJira(t)
	first := defFile(t, defender.TicketsFile{Open: []defender.TicketPath{
		defPath(defPathA, "h1", "CVE-2099-0001"), defPath(defPathB, "h9")}})

	r := runDef(t, c, first, true)
	if len(fj.created) != 2 || r.Paths[defPathA].Action != "created" || r.Paths[defPathB].Action != "created" {
		t.Fatalf("created %d, refs %+v", len(fj.created), r.Paths)
	}
	var urgent map[string]any
	for _, f := range fj.created {
		if strings.HasPrefix(f["summary"].(string), "URGENT Defender: ") {
			urgent = f
		}
	}
	if urgent == nil {
		t.Fatal("the KEV path was not filed URGENT")
	}
	labels := urgent["labels"].([]any)
	if !containsAny(labels, defenderUrgentLabel) || !containsAny(labels, "cti-defender-"+defPathA) || !containsAny(labels, "cti-agent") ||
		!containsAny(labels, jira.RemediationLabel) {
		t.Errorf("labels %v", labels)
	}
	desc := urgent["description"].(string)
	if !strings.Contains(desc, "CVE-2099-0001") || strings.Contains(desc, "team|*bold*") ||
		!strings.Contains(desc, "[Open the attack path in the Azure portal|https://portal.azure.com/") {
		t.Errorf("description:\n%s", desc)
	}
	for _, s := range fj.searches {
		if !strings.Contains(s, `labels = "cti-agent"`) || !strings.Contains(s, "statusCategory != Done") {
			t.Errorf("search %q is not the fleet's own open tickets", s)
		}
	}

	// Same facts: nothing written.
	r = runDef(t, c, first, true)
	if len(fj.created) != 2 || r.Paths[defPathA].Action != "unchanged" || len(fj.comments) != 0 {
		t.Fatalf("a quiet run wrote: created %d, comments %v, refs %+v", len(fj.created), fj.comments, r.Paths)
	}
	keyA := r.Paths[defPathA].Key

	// A changes, B closes.
	second := defFile(t, defender.TicketsFile{
		Open:   []defender.TicketPath{defPath(defPathA, "h2", "CVE-2099-0001")},
		Closed: []defender.TicketClosed{{ID: defPathB, Host: "VM-WEB-01", Line: "Closed: no longer returned."}},
	})
	r = runDef(t, c, second, true)
	keyB := r.Paths[defPathB].Key
	if r.Paths[defPathA].Action != "commented" || r.Paths[defPathB].Action != "commented" ||
		len(fj.comments[keyA]) != 1 || len(fj.comments[keyB]) != 1 {
		t.Fatalf("refs %+v comments %v", r.Paths, fj.comments)
	}
	if !strings.Contains(fj.comments[keyB][0], "does not close this ticket") {
		t.Errorf("closed comment: %q", fj.comments[keyB][0])
	}

	// Run again: the close was said once.
	r = runDef(t, c, second, true)
	if len(fj.comments[keyB]) != 1 || r.Paths[defPathB].Action != "unchanged" {
		t.Fatalf("the close was said twice: %v", fj.comments[keyB])
	}

	// B comes back: its ticket hears so.
	third := defFile(t, defender.TicketsFile{Open: []defender.TicketPath{defPath(defPathB, "h9")}})
	r = runDef(t, c, third, true)
	if r.Paths[defPathB].Action != "commented" || len(fj.comments[keyB]) != 2 || len(fj.created) != 2 {
		t.Fatalf("reopened: refs %+v comments %v", r.Paths, fj.comments[keyB])
	}
}

func TestDefenderDryRunAndClosedGateWriteNothing(t *testing.T) {
	path := defFile(t, defender.TicketsFile{Open: []defender.TicketPath{defPath(defPathA, "h1")}})

	fj, c := newDefJira(t)
	if r := runDef(t, c, path, false); r.Paths[defPathA].Action != "would-create" || len(fj.created) != 0 {
		t.Fatalf("dry run: %+v, created %d", r.Paths, len(fj.created))
	}

	fj, c = newDefJira(t)
	ref := filepath.Join(t.TempDir(), "refs.json")
	shut := testCfg
	shut.JiraAllowCreate = ""
	if rc := doDefenderPaths(context.Background(), c, shut, path, true, time.Now(), ref); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	r, err := defender.ReadRefs(ref)
	if err != nil || r.Paths[defPathA].Action != "gate-closed" || len(fj.created) != 0 {
		t.Fatalf("gate closed: %+v %v, created %d", r, err, len(fj.created))
	}
}

func TestDefenderRefusesADamagedTicketsFile(t *testing.T) {
	_, c := newDefJira(t)
	p := filepath.Join(t.TempDir(), "tickets.json")
	_ = os.WriteFile(p, []byte(`{"schema":"cti-defender-tickets/1","open":[{"id":"not-an-id"}]}`), 0o600)
	if rc := doDefenderPaths(context.Background(), c, testCfg, p, true, time.Now(), ""); rc == exitOK {
		t.Fatal("a tickets file with a bad path ID was accepted")
	}
}

func TestDefenderTicketsAreListedByTheFollowUp(t *testing.T) {
	_, c := newFakeJira(t, map[string]any{"key": "SEC-90", "fields": map[string]any{
		"summary": "URGENT Defender: VM-WEB-01 is internet-exposed",
		"status":  map[string]any{"name": "To Do", "statusCategory": map[string]any{"key": "new"}},
		"labels":  []string{"cti-agent", defenderLabel, "cti-defender-" + defPathA}}})
	sc := &scanner{}
	refs := followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	if r, ok := refs["defender:SEC-90"]; !ok || r.Kind != defenderRefKind || r.CVE != "Defender path" {
		t.Errorf("Defender ticket: %+v (present %v)", r, ok)
	}
	if len(sc.calls) != 0 {
		t.Errorf("the scanner was asked about a Defender ticket: %v", sc.calls)
	}
	if k := ticketKind([]string{"cti-agent", defenderLabel}); k != "Defender" {
		t.Errorf("--list kind %q", k)
	}
}

func containsAny(list []any, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// setPrio gives one test the CR project's priority names, and puts the
// zero value (no priorities, as every other test runs) back afterwards.
func setPrio(t *testing.T) {
	t.Helper()
	prio = jira.Priorities{Critical: "Critical", High: "High", Medium: "Medium", Low: "Normal (Low)", Raise: true}
	t.Cleanup(func() { prio = jira.Priorities{} })
}

func defPriority(fj *defJira, key string) string {
	fj.mu.Lock()
	defer fj.mu.Unlock()
	p, _ := fj.issues[key]["fields"].(map[string]any)["priority"].(map[string]any)
	n, _ := p["name"].(string)
	return n
}

// A path's ticket is filed at the priority its risk earns (critical when a
// CVE on it is on KEV), raised when Defender rates it worse, and never
// touched again once a person picks another priority - the fleet says once
// what it would choose instead.
func TestDefenderPriority(t *testing.T) {
	setPrio(t)
	fj, c := newDefJira(t)
	a, b := defPath(defPathA, "h1", "CVE-2099-0001"), defPath(defPathB, "h9")
	r := runDef(t, c, defFile(t, defender.TicketsFile{Open: []defender.TicketPath{a, b}}), true)
	keyA, keyB := r.Paths[defPathA].Key, r.Paths[defPathB].Key
	if got := defPriority(fj, keyA); got != "Critical" {
		t.Errorf("the KEV path: priority %q, want Critical", got)
	}
	if got := defPriority(fj, keyB); got != "High" {
		t.Errorf("the High path: priority %q, want High", got)
	}

	// Defender now rates path B Critical: raised, with a comment saying why.
	b.Risk, b.Hash = "Critical", "h10"
	runDef(t, c, defFile(t, defender.TicketsFile{Open: []defender.TicketPath{a, b}}), true)
	if got := defPriority(fj, keyB); got != "Critical" {
		t.Errorf("after Defender rated it Critical: %q", got)
	}
	if !anyContains(fj.comments[keyB], "raised this ticket's priority from High to Critical") {
		t.Errorf("no raise comment: %q", fj.comments[keyB])
	}

	// A dry run of the note a hand-set priority gets writes nothing.
	fj.mu.Lock()
	fj.issues[keyB]["fields"].(map[string]any)["priority"] = map[string]any{"name": "Medium"}
	fj.mu.Unlock()
	before := len(fj.comments[keyB])
	runDef(t, c, defFile(t, defender.TicketsFile{Open: []defender.TicketPath{a, b}}), false)
	if len(fj.comments[keyB]) != before || defPriority(fj, keyB) != "Medium" {
		t.Error("a dry run wrote to Jira")
	}

	// A person set Medium: left alone, said once, then quiet.
	runDef(t, c, defFile(t, defender.TicketsFile{Open: []defender.TicketPath{a, b}}), true)
	runDef(t, c, defFile(t, defender.TicketsFile{Open: []defender.TicketPath{a, b}}), true)
	if got := defPriority(fj, keyB); got != "Medium" {
		t.Errorf("a priority a person set was changed to %q", got)
	}
	notes := 0
	for _, cm := range fj.comments[keyB] {
		if strings.Contains(cm, "was set by hand") {
			notes++
		}
	}
	if notes != 1 {
		t.Errorf("%d notes about the hand-set priority, want 1", notes)
	}
}

func anyContains(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// A raise the fleet would make is written only by a real run with the write
// gate open: a dry run and a closed gate leave the priority and the comments
// as they are.
func TestDefenderPriorityRaiseNeedsARealRunAndAnOpenGate(t *testing.T) {
	setPrio(t)
	fj, c := newDefJira(t)
	b := defPath(defPathB, "h1")
	r := runDef(t, c, defFile(t, defender.TicketsFile{Open: []defender.TicketPath{b}}), true)
	key := r.Paths[defPathB].Key
	if got := defPriority(fj, key); got != "High" {
		t.Fatalf("filed at %q, want High", got)
	}

	b.Risk, b.Hash = "Critical", "h2"
	worse := defFile(t, defender.TicketsFile{Open: []defender.TicketPath{b}})
	runDef(t, c, worse, false)
	closed := testCfg
	closed.JiraAllowCreate = ""
	ref := filepath.Join(t.TempDir(), "refs.json")
	if rc := doDefenderPaths(context.Background(), c, closed, worse, true, time.Now(), ref); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	if got := defPriority(fj, key); got != "High" || len(fj.comments[key]) != 0 {
		t.Fatalf("a dry run or a closed gate wrote: priority %q, comments %q", got, fj.comments[key])
	}

	runDef(t, c, worse, true)
	if got := defPriority(fj, key); got != "Critical" {
		t.Errorf("a real run left the priority at %q", got)
	}
}
