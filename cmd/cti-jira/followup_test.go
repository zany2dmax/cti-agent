package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/jira"
	"github.com/zany2dmax/cti-agent/internal/vulnlookup"
)

// fakeJira serves the four endpoints the follow-up touches and records what
// was written. Synthetic keys and CVEs throughout.
type fakeJira struct {
	mu       sync.Mutex
	issues   []map[string]any
	state    map[string]jira.ExposureState // by issue key
	comments map[string][]string
	propPuts map[string]int
	titles   map[string]string // summary PUTs, by issue key
}

func newFakeJira(t *testing.T, issues ...map[string]any) (*fakeJira, *jira.Client) {
	t.Helper()
	fj := &fakeJira{issues: issues, state: map[string]jira.ExposureState{},
		comments: map[string][]string{}, propPuts: map[string]int{}, titles: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fj.mu.Lock()
		defer fj.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && p == "/rest/api/3/search/jql":
			_ = json.NewEncoder(w).Encode(map[string]any{"issues": fj.issues, "isLast": true})
		case strings.Contains(p, "/properties/"):
			key := strings.Split(strings.TrimPrefix(p, "/rest/api/2/issue/"), "/")[0]
			if r.Method == http.MethodGet {
				st, ok := fj.state[key]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"key": jira.PropertyKey, "value": st})
				return
			}
			var st jira.ExposureState
			_ = json.Unmarshal(body, &st)
			fj.state[key] = st
			fj.propPuts[key]++
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(p, "/comment"):
			key := strings.Split(strings.TrimPrefix(p, "/rest/api/2/issue/"), "/")[0]
			var c struct {
				Body string `json:"body"`
			}
			_ = json.Unmarshal(body, &c)
			fj.comments[key] = append(fj.comments[key], c.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case strings.HasSuffix(p, "/attachments"):
			_, _ = io.WriteString(w, `[]`)
		case r.Method == http.MethodPut && strings.Count(strings.TrimPrefix(p, "/rest/api/2/issue/"), "/") == 0:
			var e struct {
				Fields struct {
					Summary string `json:"summary"`
				} `json:"fields"`
			}
			_ = json.Unmarshal(body, &e)
			fj.titles[strings.TrimPrefix(p, "/rest/api/2/issue/")] = e.Fields.Summary
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, p)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return fj, jira.New(srv.URL, "fleet@example.com", "token")
}

func ticket(key, cve, category string) map[string]any {
	return map[string]any{
		"key": key,
		"fields": map[string]any{
			"summary": "synthetic",
			"status": map[string]any{"name": "In Progress",
				"statusCategory": map[string]any{"key": category}},
			"labels": []string{"cti-" + strings.ToLower(cve), "cti-agent"},
		},
	}
}

// scanner answers per CVE, counting the calls it receives.
type scanner struct {
	answers map[string]vulnlookup.Result
	errs    map[string]error
	calls   map[string]int
}

func (s *scanner) look(_ context.Context, cve string) (vulnlookup.Result, error) {
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[cve]++
	return s.answers[cve], s.errs[cve]
}

var testCfg = config.Config{JiraProjectKey: "SEC", JiraAllowCreate: "SEC"}

func previously(fj *fakeJira, key, cve string, hosts ...string) {
	st := jira.StateFrom(jira.Finding{CVE: cve, Hosts: hosts}, key, time.Now().Add(-48*time.Hour))
	st.LastReportedAt = time.Now().Add(-30 * 24 * time.Hour) // outside the weekly limit
	fj.state[key] = st
}

func TestAFixedVulnerabilityFinallyGetsItsResolvedComment(t *testing.T) {
	// The comment existed and could never be sent: the morning path keeps
	// PRESENT findings only, and a fixed CVE is not present.
	fj, c := newFakeJira(t, ticket("SEC-1", "CVE-2026-1111", "indeterminate"))
	previously(fj, "SEC-1", "CVE-2026-1111", "host-a", "host-b", "host-c")
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-1111": {CVE: "CVE-2026-1111", Status: vulnlookup.StatusNotPresent},
	}}

	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)

	got := fj.comments["SEC-1"]
	if len(got) != 1 || !strings.Contains(got[0], "No detections remain") {
		t.Fatalf("comments = %q, want one 'No detections remain'", got)
	}
	if !strings.Contains(got[0], "(was 3)") {
		t.Errorf("the comment does not say how many hosts it was: %q", got[0])
	}
}

func TestAFailedLookupNeverSaysResolved(t *testing.T) {
	// THE ONE THAT MATTERS. A Qualys outage is reported as UNKNOWN with an
	// error and zero hosts. Read as "zero detections", it would tell IT a
	// live exposure was fixed.
	fj, c := newFakeJira(t, ticket("SEC-2", "CVE-2026-2222", "indeterminate"))
	previously(fj, "SEC-2", "CVE-2026-2222", "host-a", "host-b")
	sc := &scanner{
		answers: map[string]vulnlookup.Result{"CVE-2026-2222": {Status: vulnlookup.StatusUnknown}},
		errs:    map[string]error{"CVE-2026-2222": errors.New("connection reset")},
	}

	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)

	if n := len(fj.comments["SEC-2"]); n != 0 {
		t.Errorf("a failed lookup produced %d comment(s): %q", n, fj.comments["SEC-2"])
	}
	if fj.propPuts["SEC-2"] != 0 {
		t.Error("a failed lookup overwrote the stored exposure - the next real answer would then compare against zero")
	}
}

func TestAnUnknownAnswerWithoutAnErrorIsAlsoNotAFix(t *testing.T) {
	// No QID mapping yet: no error, status UNKNOWN, zero hosts.
	fj, c := newFakeJira(t, ticket("SEC-3", "CVE-2026-3333", "indeterminate"))
	previously(fj, "SEC-3", "CVE-2026-3333", "host-a")
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-3333": {Status: vulnlookup.StatusUnknown, Reason: "no QID mapping"},
	}}
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	if len(fj.comments["SEC-3"]) != 0 || fj.propPuts["SEC-3"] != 0 {
		t.Error("an UNKNOWN answer was compared with the ticket")
	}
}

func TestNotPresentWithAnErrorIsRefused(t *testing.T) {
	if ok, _ := followUpVerdict(vulnlookup.Result{Status: vulnlookup.StatusNotPresent},
		errors.New("partial page")); ok {
		t.Error("an answer that came with an error was trusted")
	}
}

func TestSpreadOnAQuietTicketIsReported(t *testing.T) {
	// The other half of the gap: a ticket whose CVE is no longer in the mail
	// used to be invisible however far it spread.
	fj, c := newFakeJira(t, ticket("SEC-4", "CVE-2026-4444", "new"))
	previously(fj, "SEC-4", "CVE-2026-4444", "host-a")
	sc := &scanner{answers: map[string]vulnlookup.Result{"CVE-2026-4444": {
		Status: vulnlookup.StatusPresent, HostCount: 3,
		Hosts: []string{"host-a", "host-b", "host-c"}, ExternalIDs: []string{"100001"}}}}

	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)

	if len(fj.comments["SEC-4"]) != 1 {
		t.Fatalf("spread to two new hosts was not commented: %q", fj.comments["SEC-4"])
	}
}

func TestNoChangeMeansNoComment(t *testing.T) {
	fj, c := newFakeJira(t, ticket("SEC-5", "CVE-2026-5555", "indeterminate"))
	previously(fj, "SEC-5", "CVE-2026-5555", "host-a", "host-b")
	sc := &scanner{answers: map[string]vulnlookup.Result{"CVE-2026-5555": {
		Status: vulnlookup.StatusPresent, HostCount: 2, Hosts: []string{"host-a", "host-b"}}}}
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	if len(fj.comments["SEC-5"]) != 0 {
		t.Errorf("an unchanged ticket was commented on - daily, that is a storm: %q",
			fj.comments["SEC-5"])
	}
}

func TestATicketHandledThisMorningIsNotComparedTwice(t *testing.T) {
	_, c := newFakeJira(t, ticket("SEC-6", "CVE-2026-6666", "indeterminate"))
	sc := &scanner{}
	followUp(context.Background(), c, testCfg, sc.look,
		map[string]bool{"CVE-2026-6666": true}, time.Now(), true)
	if sc.calls["CVE-2026-6666"] != 0 {
		t.Error("a CVE the morning path already handled was looked up again")
	}
}

func TestATicketWithNoCVELabelIsLeftAlone(t *testing.T) {
	issue := ticket("SEC-7", "CVE-2026-7777", "indeterminate")
	issue["fields"].(map[string]any)["labels"] = []string{"cti-agent"}
	fj, c := newFakeJira(t, issue)
	sc := &scanner{}
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	if len(sc.calls) != 0 || len(fj.comments) != 0 {
		t.Error("a ticket with no CVE label was acted on")
	}
}

func TestADryRunWritesNothing(t *testing.T) {
	fj, c := newFakeJira(t, ticket("SEC-8", "CVE-2026-8888", "indeterminate"))
	previously(fj, "SEC-8", "CVE-2026-8888", "host-a")
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-8888": {Status: vulnlookup.StatusNotPresent}}}
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), false)
	if len(fj.comments["SEC-8"]) != 0 || fj.propPuts["SEC-8"] != 0 {
		t.Error("a dry run wrote to Jira")
	}
}

func TestAClosedWriteGateWritesNothing(t *testing.T) {
	// JIRA_ALLOW_CREATE empty means "do not write to Jira". It used to stop
	// new tickets only; comments and attachments on existing ones went ahead.
	fj, c := newFakeJira(t, ticket("SEC-9", "CVE-2026-9999", "indeterminate"))
	previously(fj, "SEC-9", "CVE-2026-9999", "host-a")
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-9999": {Status: vulnlookup.StatusNotPresent}}}
	closed := config.Config{JiraProjectKey: "SEC"}
	refs := followUp(context.Background(), c, closed, sc.look, map[string]bool{}, time.Now(), true)
	if len(fj.comments["SEC-9"]) != 0 || fj.propPuts["SEC-9"] != 0 {
		t.Error("a closed write gate still wrote to Jira")
	}
	if refs["CVE-2026-9999"].Key != "SEC-9" {
		t.Errorf("the digest lost the ticket link: %+v", refs)
	}
}

func TestTheSearchSelectsTheFleetsOwnTickets(t *testing.T) {
	q := followUpJQL("SEC")
	for _, want := range []string{`project = "SEC"`, `labels = "cti-agent"`,
		`statusCategory != Done`, `updated >= -30d`} {
		if !strings.Contains(q, want) {
			t.Errorf("JQL lacks %s: %s", want, q)
		}
	}
}

func TestTheCVEComesFromTheIdempotencyLabel(t *testing.T) {
	for labels, want := range map[string]string{
		"cti-agent,cti-cve-2026-1234":  "CVE-2026-1234",
		"CTI-CVE-2026-12345,cti-agent": "CVE-2026-12345",
		"cti-agent,urgent":             "",
		// Anyone who can edit labels can write any text after the prefix: only a
		// CVE id comes back.
		"cti-agent,cti-cve-2026-9":             "",
		"cti-agent,cti-cve-<script>alert(1)":   "",
		"cti-agent,cti-cve-2026-1234-and-more": "",
	} {
		if got := cveFromLabels(strings.Split(labels, ",")); got != want {
			t.Errorf("cveFromLabels(%s) = %q, want %q", labels, got, want)
		}
	}
	// And it is the inverse of the label the fleet writes.
	if got := cveFromLabels([]string{jira.IdempotencyLabel("CVE-2026-4242")}); got != "CVE-2026-4242" {
		t.Errorf("round trip through IdempotencyLabel = %q", got)
	}
}

// ─── through the entry point the operator runs ─────────────────────────────

// withScanner swaps the real Qualys lookup for a fake for one test.
func withScanner(t *testing.T, sc *scanner) {
	t.Helper()
	saved := scannerFor
	scannerFor = func(context.Context, config.Config) (hostFiller, error) { return sc.look, nil }
	t.Cleanup(func() { scannerFor = saved })
}

func TestTheFollowUpFlagReachesTheFollowUp(t *testing.T) {
	// THE REGRESSION THIS FILE MISSED. The commit that added --follow-up never
	// called followUp() from doFromEnriched. The flag parsed, Go accepted the
	// unused parameter, and every test above passed because they call
	// followUp() directly. The operator's dry run against four open tickets
	// printed no follow-up line at all, and that was the first sign.
	fj, c := newFakeJira(t, ticket("SEC-20", "CVE-2026-2020", "indeterminate"))
	previously(fj, "SEC-20", "CVE-2026-2020", "host-a", "host-b")
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-2020": {Status: vulnlookup.StatusNotPresent}}}
	withScanner(t, sc)

	// Today's findings exist but none qualifies - the shape of the real run.
	path := writeEnriched(t, `{"findings":[{"cve":"CVE-2026-0001","status":"NOT_PRESENT","priority":"Sev3"}]}`)
	doFromEnriched(context.Background(), c, testCfg, path, true, false, true)

	if sc.calls["CVE-2026-2020"] != 1 {
		t.Fatalf("--follow-up did not re-check the open ticket (lookups: %v)", sc.calls)
	}
	if len(fj.comments["SEC-20"]) != 1 {
		t.Errorf("the fixed CVE got no resolved comment: %q", fj.comments["SEC-20"])
	}
}

func TestWithoutTheFlagNoTicketIsReChecked(t *testing.T) {
	fj, c := newFakeJira(t, ticket("SEC-21", "CVE-2026-2121", "indeterminate"))
	previously(fj, "SEC-21", "CVE-2026-2121", "host-a")
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-2121": {Status: vulnlookup.StatusNotPresent}}}
	withScanner(t, sc)
	path := writeEnriched(t, `{"findings":[]}`)
	doFromEnriched(context.Background(), c, testCfg, path, true, false, false)
	if len(sc.calls) != 0 || len(fj.comments) != 0 {
		t.Error("tickets were re-checked without --follow-up")
	}
}

func TestTheFollowUpRunsWithNoFindingsFileAtAll(t *testing.T) {
	// It used to return on a missing enriched file before reaching the
	// follow-up, saying only "no tickets this run".
	fj, c := newFakeJira(t, ticket("SEC-22", "CVE-2026-2222", "indeterminate"))
	previously(fj, "SEC-22", "CVE-2026-2222", "host-a")
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-2222": {Status: vulnlookup.StatusNotPresent}}}
	withScanner(t, sc)

	for _, path := range []string{"", t.TempDir() + "/does-not-exist.json"} {
		sc.calls = nil
		doFromEnriched(context.Background(), c, testCfg, path, false, false, true)
		if sc.calls["CVE-2026-2222"] != 1 {
			t.Errorf("path %q: the follow-up did not run", path)
		}
	}
	if len(fj.comments) != 0 {
		t.Error("a dry run commented")
	}
}

func TestAScannerThatWillNotLoadStopsTheFollowUpAndSaysSo(t *testing.T) {
	fj, c := newFakeJira(t, ticket("SEC-23", "CVE-2026-2323", "indeterminate"))
	saved := scannerFor
	scannerFor = func(context.Context, config.Config) (hostFiller, error) {
		return nil, errors.New("kb cache: permission denied")
	}
	t.Cleanup(func() { scannerFor = saved })
	doFromEnriched(context.Background(), c, testCfg, "", true, false, true)
	if len(fj.comments) != 0 {
		t.Error("tickets were touched with no scanner to compare against")
	}
}

// With no scanner the daily cannot re-check, but it still lists every fleet
// ticket - the spreadsheet ticket needs no scanner - and says so.
func TestAScannerThatWillNotLoadStillListsTheTicketsForTheDigest(t *testing.T) {
	fj, c := newFakeJira(t, ticket("SEC-23", "CVE-2026-2323", "indeterminate"), sheetTicket())
	saved := scannerFor
	scannerFor = func(context.Context, config.Config) (hostFiller, error) {
		return nil, errors.New("kb cache: permission denied")
	}
	t.Cleanup(func() { scannerFor = saved })
	path := writeEnriched(t, `{"findings":[]}`)

	doFromEnriched(context.Background(), c, testCfg, path, true, false, true)
	b, err := os.ReadFile(TicketMapPath(path))
	if err != nil {
		t.Fatalf("no ticket map: %v", err)
	}
	var tm TicketMap
	if err := json.Unmarshal(b, &tm); err != nil {
		t.Fatal(err)
	}
	if !tm.ListedOnly || tm.Tickets[sheetFixesRefKey].Key != "SEC-77" || tm.Tickets["CVE-2026-2323"].Key != "SEC-23" {
		t.Errorf("map = %+v", tm)
	}
	if len(fj.comments) != 0 {
		t.Error("tickets were touched with no scanner to compare against")
	}

	// Never over a map already written today (a re-checked one, say).
	real := TicketMap{Generated: "x", Tickets: map[string]TicketRef{"CVE-2026-9": {Key: "SEC-9", Checked: true}}}
	if err := writeTicketMap(TicketMapPath(path), real); err != nil {
		t.Fatal(err)
	}
	doFromEnriched(context.Background(), c, testCfg, path, true, false, true)
	if b, _ := os.ReadFile(TicketMapPath(path)); !strings.Contains(string(b), "SEC-9") {
		t.Error("the fallback replaced a map already written today")
	}

	// A dry run still writes nothing.
	_ = os.Remove(TicketMapPath(path))
	doFromEnriched(context.Background(), c, testCfg, path, false, false, true)
	if _, err := os.Stat(TicketMapPath(path)); err == nil {
		t.Error("a dry run wrote the ticket map")
	}
}

func TestAHeldSev5ReachesTheDigestsTicketMap(t *testing.T) {
	// CVE-2026-111497 was held for approval and the only trace was one journal
	// line. The map the digest reads must name it, with its host count.
	_, c := newFakeJira(t)
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-5555": present("host-a", "host-b", "host-c")}}
	withScanner(t, sc)
	path := writeEnriched(t, `{"findings":[{"cve":"CVE-2026-5555","status":"PRESENT","priority":"Sev5"}]}`)

	doFromEnriched(context.Background(), c, testCfg, path, true, false, false)

	raw, err := os.ReadFile(TicketMapPath(path))
	if err != nil {
		t.Fatalf("no ticket map written: %v", err)
	}
	var tm TicketMap
	if err := json.Unmarshal(raw, &tm); err != nil {
		t.Fatal(err)
	}
	if len(tm.Held) != 1 || tm.Held[0].CVE != "CVE-2026-5555" || tm.Held[0].Hosts != 3 {
		t.Errorf("held = %+v, want CVE-2026-5555 with 3 hosts", tm.Held)
	}
	if len(tm.Tickets) != 0 {
		t.Errorf("a held CVE must not appear as a ticket: %+v", tm.Tickets)
	}
}

func TestOnlyAnUnapprovedSev5IsMarkedHeld(t *testing.T) {
	_, c := newFakeJira(t)
	f := jira.Finding{CVE: "CVE-2026-5556", Severity: 5, Hosts: []string{"host-a"}}
	now := time.Now()

	ref, err := fileOrUpdate(context.Background(), c, testCfg, f, now, false, false)
	if err != nil || !ref.Held || ref.CVE != f.CVE || ref.Hosts != 1 {
		t.Errorf("unapproved: ref=%+v err=%v, want held with 1 host", ref, err)
	}
	// Approved (a dry run, so nothing is written): no longer held.
	ref, err = fileOrUpdate(context.Background(), c, testCfg, f, now, false, true)
	if err != nil || ref.Held {
		t.Errorf("approved: ref=%+v err=%v, want not held", ref, err)
	}
	// KEV files without approval, so it is never held either.
	f.KEV = true
	ref, _ = fileOrUpdate(context.Background(), c, testCfg, f, now, false, false)
	if ref.Held {
		t.Errorf("a KEV finding was marked held: %+v", ref)
	}
}

func writeEnriched(t *testing.T, body string) string {
	t.Helper()
	p := t.TempDir() + "/enriched-2026-10-06.json"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// ─── noise: what counts as new, and how often IT hears about it ────────────

// reportedAt stores the set IT was told about, and when.
func reportedAt(fj *fakeJira, key, cve string, at time.Time, hosts ...string) {
	st := jira.StateFrom(jira.Finding{CVE: cve, Hosts: hosts}, key, at)
	st.LastReportedAt = at
	fj.state[key] = st
}

func present(hosts ...string) vulnlookup.Result {
	return vulnlookup.Result{Status: vulnlookup.StatusPresent, HostCount: len(hosts), Hosts: hosts}
}

func TestAHostThatMissedAScanIsNotNewWhenItComesBack(t *testing.T) {
	// The noise the operator's dry run exposed. One scan misses host-c; the
	// next sees it again. It was never gone from IT's point of view, and
	// announcing it as "newly affected" on a ticket with hundreds of hosts
	// happens most mornings.
	now := time.Now()
	fj, c := newFakeJira(t, ticket("SEC-40", "CVE-2026-4040", "indeterminate"))
	reportedAt(fj, "SEC-40", "CVE-2026-4040", now.Add(-10*24*time.Hour), "host-a", "host-b", "host-c")
	sc := &scanner{answers: map[string]vulnlookup.Result{}}

	sc.answers["CVE-2026-4040"] = present("host-a", "host-b") // the scan that missed one
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now, true)
	if fj.propPuts["SEC-40"] != 0 {
		t.Fatal("a run that told IT nothing overwrote the set IT was told about")
	}

	sc.answers["CVE-2026-4040"] = present("host-a", "host-b", "host-c") // it is back
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now.Add(24*time.Hour), true)
	if n := len(fj.comments["SEC-40"]); n != 0 {
		t.Errorf("a host back from one missed scan was announced as new: %q", fj.comments["SEC-40"])
	}
}

func TestNewHostsAreHeldForAWeekAndThenReportedTogether(t *testing.T) {
	now := time.Now()
	fj, c := newFakeJira(t, ticket("SEC-41", "CVE-2026-4141", "indeterminate"))
	reportedAt(fj, "SEC-41", "CVE-2026-4141", now.Add(-2*24*time.Hour), "host-a")
	sc := &scanner{answers: map[string]vulnlookup.Result{}}

	sc.answers["CVE-2026-4141"] = present("host-a", "host-b")
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now, true)
	sc.answers["CVE-2026-4141"] = present("host-a", "host-b", "host-c")
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now.Add(24*time.Hour), true)
	if n := len(fj.comments["SEC-41"]); n != 0 {
		t.Fatalf("a host-change comment went out %d time(s) inside the week", n)
	}

	// Seven days after the last report: due. One comment, naming both.
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now.Add(5*24*time.Hour), true)
	got := fj.comments["SEC-41"]
	if len(got) != 1 {
		t.Fatalf("comments after the week = %d, want 1", len(got))
	}
	for _, h := range []string{"host-b", "host-c"} {
		if !strings.Contains(got[0], h) {
			t.Errorf("the batched comment does not name %s:\n%s", h, got[0])
		}
	}
	// And the clock restarts from that comment.
	sc.answers["CVE-2026-4141"] = present("host-a", "host-b", "host-c", "host-d")
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now.Add(6*24*time.Hour), true)
	if len(fj.comments["SEC-41"]) != 1 {
		t.Error("a second host-change comment went out a day after the first")
	}
}

func TestResolvedIsNeverHeld(t *testing.T) {
	now := time.Now()
	fj, c := newFakeJira(t, ticket("SEC-42", "CVE-2026-4242", "indeterminate"))
	reportedAt(fj, "SEC-42", "CVE-2026-4242", now.Add(-24*time.Hour), "host-a")
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-4242": {Status: vulnlookup.StatusNotPresent}}}
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now, true)
	if len(fj.comments["SEC-42"]) != 1 || !strings.Contains(fj.comments["SEC-42"][0], "No detections remain") {
		t.Errorf("the all-clear was held: %q", fj.comments["SEC-42"])
	}
}

func TestAComebackAfterTheAllClearIsNotHeld(t *testing.T) {
	// IT was told it was gone yesterday. It is back. Waiting a week to say so
	// would make the all-clear look more trustworthy than it was.
	now := time.Now()
	fj, c := newFakeJira(t, ticket("SEC-43", "CVE-2026-4343", "indeterminate"))
	reportedAt(fj, "SEC-43", "CVE-2026-4343", now.Add(-24*time.Hour)) // zero hosts
	sc := &scanner{answers: map[string]vulnlookup.Result{"CVE-2026-4343": present("host-a")}}
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now, true)
	if len(fj.comments["SEC-43"]) != 1 {
		t.Errorf("a regression after the all-clear was held: %q", fj.comments["SEC-43"])
	}
}

func TestANewQIDIsNotHeld(t *testing.T) {
	now := time.Now()
	fj, c := newFakeJira(t, ticket("SEC-44", "CVE-2026-4444", "indeterminate"))
	reportedAt(fj, "SEC-44", "CVE-2026-4444", now.Add(-24*time.Hour), "host-a")
	res := present("host-a")
	res.ExternalIDs = []string{"100001"}
	sc := &scanner{answers: map[string]vulnlookup.Result{"CVE-2026-4444": res}}
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now, true)
	if len(fj.comments["SEC-44"]) != 1 {
		t.Errorf("a new QID was held: %q", fj.comments["SEC-44"])
	}
}

func TestThePreviewSaysWhenAHeldCommentIsDue(t *testing.T) {
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	prev := jira.StateFrom(jira.Finding{CVE: "CVE-2026-4545", Hosts: []string{"host-a"}}, "SEC-45", now)
	prev.LastReportedAt = now.Add(-2 * 24 * time.Hour)
	f := jira.Finding{CVE: "CVE-2026-4545", Hosts: []string{"host-a", "host-b"}}
	got := planUpdate(issueIn("indeterminate"), &prev, f, now).describe(f)
	if !strings.Contains(got, "held for the weekly comment, due 2026-10-11") {
		t.Errorf("preview = %q", got)
	}
}

func TestTheSetupTestTicketIsRecognisedAndNotLookedUp(t *testing.T) {
	_, c := newFakeJira(t, ticket("SEC-46", testCVE, "indeterminate"))
	sc := &scanner{}
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	if sc.calls[testCVE] != 0 {
		t.Error("the setup test ticket was sent to the scanner")
	}
}

func TestATestTicketDoesNotCarryTheLabelTheFollowUpSelectsOn(t *testing.T) {
	for _, l := range testLabels(testFinding(time.Now())) {
		if l == "cti-agent" {
			t.Fatal("a new test ticket would be picked up by the follow-up as a real one")
		}
		if l == jira.RemediationLabel {
			t.Fatal("a test ticket would land in the help desk's remediation queue")
		}
	}
}

func TestTheUpgradeMorningStartsTheClockInsteadOfCommenting(t *testing.T) {
	// State from before the weekly limit has no LastReportedAt, and its host
	// list is the last RUN's - so "1 new host" against it is mostly a host one
	// scan missed. The operator's dry run showed three of four real tickets
	// about to be commented on for exactly that. Hold the change and start the
	// clock; a host still there in a week goes out in the normal comment.
	now := time.Now()
	fj, c := newFakeJira(t, ticket("SEC-47", "CVE-2026-4747", "indeterminate"))
	legacy := jira.StateFrom(jira.Finding{CVE: "CVE-2026-4747",
		Hosts: []string{"host-a", "host-b"}}, "SEC-47", now.Add(-3*24*time.Hour))
	fj.state["SEC-47"] = legacy // no LastReportedAt
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-4747": present("host-a", "host-c")}} // one swapped

	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now, true)
	if n := len(fj.comments["SEC-47"]); n != 0 {
		t.Fatalf("the upgrade morning commented: %q", fj.comments["SEC-47"])
	}
	st := fj.state["SEC-47"]
	if st.LastReportedAt.IsZero() {
		t.Fatal("the weekly clock was not started")
	}
	if st.HostCount != 2 || !strings.Contains(strings.Join(st.Hosts, ","), "host-b") {
		t.Errorf("starting the clock rewrote the stored host list: %+v", st.Hosts)
	}

	// A week on, host-c is still there: it goes out, once.
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now.Add(7*24*time.Hour), true)
	got := fj.comments["SEC-47"]
	if len(got) != 1 || !strings.Contains(got[0], "host-c") {
		t.Errorf("after the week, comments = %q", got)
	}
}

func TestTheUpgradeMorningStillSaysResolved(t *testing.T) {
	now := time.Now()
	fj, c := newFakeJira(t, ticket("SEC-48", "CVE-2026-4848", "indeterminate"))
	fj.state["SEC-48"] = jira.StateFrom(jira.Finding{CVE: "CVE-2026-4848",
		Hosts: []string{"host-a"}}, "SEC-48", now.Add(-3*24*time.Hour))
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-4848": {Status: vulnlookup.StatusNotPresent}}}
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, now, true)
	if len(fj.comments["SEC-48"]) != 1 {
		t.Error("the all-clear was held on pre-upgrade state")
	}
}

// The digest links a finding to its ticket on any day, not only the day the
// CVE was back in the mail. So the follow-up hands back every fleet ticket it
// saw - checked, already handled, unanswered by the scanner, or closed - and
// never the setup test ticket.
func TestFollowUpReturnsEveryFleetTicketForTheDigest(t *testing.T) {
	fj, c := newFakeJira(t,
		ticket("SEC-1", "CVE-2026-1111", "indeterminate"),
		ticket("SEC-2", "CVE-2026-2222", "done"),
		ticket("SEC-3", "CVE-2026-3333", "indeterminate"),
		ticket("SEC-4", testCVE, "indeterminate"),
	)
	previously(fj, "SEC-1", "CVE-2026-1111", "host-a")
	sc := &scanner{
		answers: map[string]vulnlookup.Result{
			"CVE-2026-1111": {CVE: "CVE-2026-1111", Status: vulnlookup.StatusPresent, Hosts: []string{"host-a"}},
			"CVE-2026-2222": {CVE: "CVE-2026-2222", Status: vulnlookup.StatusNotPresent},
		},
		errs: map[string]error{"CVE-2026-3333": errors.New("scanner down")},
	}
	refs := followUp(context.Background(), c, testCfg, sc.look,
		map[string]bool{"CVE-2026-2222": true}, time.Now(), false)

	for cve, key := range map[string]string{
		"CVE-2026-1111": "SEC-1", // checked
		"CVE-2026-2222": "SEC-2", // closed, and already handled this run
		"CVE-2026-3333": "SEC-3", // the scanner could not answer
	} {
		r, ok := refs[cve]
		if !ok || r.Key != key || !strings.HasSuffix(r.URL, "/browse/"+key) || r.Status == "" {
			t.Errorf("%s: ref = %+v, want %s with a browse URL and a status", cve, r, key)
		}
	}
	if _, ok := refs[testCVE]; ok {
		t.Error("the setup test ticket was handed to the digest")
	}
}

func TestTheFollowUpTellsTheDigestWhatItDid(t *testing.T) {
	// The FLEET TICKETS section renders these. Before it, the digest showed a
	// ticket only on a day its CVE was in the mail, and what the re-check
	// found reached Jira and nobody reading the email.
	fj, c := newFakeJira(t,
		ticket("SEC-1", "CVE-2026-1111", "indeterminate"),
		ticket("SEC-2", "CVE-2026-2222", "indeterminate"))
	previously(fj, "SEC-1", "CVE-2026-1111", "host-a", "host-b")
	sc := &scanner{
		answers: map[string]vulnlookup.Result{
			"CVE-2026-1111": {CVE: "CVE-2026-1111", Status: vulnlookup.StatusNotPresent}},
		errs: map[string]error{"CVE-2026-2222": errors.New("scanner down")},
	}
	refs := followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)

	got := refs["CVE-2026-1111"]
	if !got.Checked || got.Hosts != 0 || got.CVE != "CVE-2026-1111" ||
		!strings.HasPrefix(got.Outcome, "commented: no detections remain") {
		t.Errorf("resolved ref = %+v", got)
	}
	left := refs["CVE-2026-2222"]
	if left.Checked || !strings.HasPrefix(left.Outcome, "not re-checked: the scanner lookup failed") {
		t.Errorf("unanswered ref = %+v", left)
	}
}

func TestPastTense(t *testing.T) {
	for in, want := range map[string]string{
		"WOULD COMMENT: no detections remain (was 3)":  "commented: no detections remain (was 3)",
		"WOULD COMMENT ONCE: closed, but ...":          "commented once: closed, but ...",
		"no stored state yet - would record 4 host(s)": "no stored state yet - recorded 4 host(s)",
	} {
		if got := pastTense(in); got != want {
			t.Errorf("pastTense(%q) = %q", in, got)
		}
	}
}

func TestTheDomainsLockDownTicketIsListedNotRechecked(t *testing.T) {
	// It carries the cti-agent label, so the follow-up search finds it. It
	// used to be counted as "no CVE label" with a note that read like a fault.
	lock := map[string]any{
		"key": "SEC-50",
		"fields": map[string]any{
			"summary": "Domain DNS lock-down",
			"status": map[string]any{"name": "Open",
				"statusCategory": map[string]any{"key": "new"}},
			"labels": []string{"cti-agent", domainsLabel},
		},
	}
	_, c := newFakeJira(t, lock)
	sc := &scanner{}
	refs := followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)

	got, ok := refs[lockdownRefKey]
	if !ok || got.Key != "SEC-50" || got.Kind != "domains-lockdown" {
		t.Fatalf("lock-down ref = %+v (present %v)", got, ok)
	}
	if len(sc.calls) != 0 {
		t.Errorf("the scanner was asked about the lock-down ticket: %v", sc.calls)
	}
}

// The VM scan lane's spreadsheet ticket carries the cti-agent label too: it
// is listed for the Daily Brief, never re-checked against the scanner, and
// not reported as "no CVE label".
func TestTheSpreadsheetTicketIsListedNotRechecked(t *testing.T) {
	sheet := map[string]any{
		"key": "SEC-77",
		"fields": map[string]any{
			"summary": "Network spreadsheet: 4 location(s) to correct",
			"status": map[string]any{"name": "Open",
				"statusCategory": map[string]any{"key": "new"}},
			"labels": []string{"cti-agent", vmscanFixesLabel},
		},
	}
	_, c := newFakeJira(t, sheet)
	sc := &scanner{}
	refs := followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)

	got, ok := refs[sheetFixesRefKey]
	if !ok || got.Key != "SEC-77" || got.Kind != "vmscan-sheet-fixes" ||
		!strings.Contains(got.Outcome, "updated by the weekly VM scan run") {
		t.Fatalf("spreadsheet ref = %+v (present %v)", got, ok)
	}
	if len(sc.calls) != 0 {
		t.Errorf("the scanner was asked about the spreadsheet ticket: %v", sc.calls)
	}
}

// Every ticket the fleet files is listed for the Daily Brief: the supplier
// lane's Kanban items, and a fleet ticket of a kind the pass does not know
// (it used to be skipped as "no CVE label").
func TestSupplierItemsAndUnknownFleetTicketsAreListed(t *testing.T) {
	issue := func(key, summary string, labels ...string) map[string]any {
		return map[string]any{"key": key, "fields": map[string]any{
			"summary": summary,
			"status":  map[string]any{"name": "To Do", "statusCategory": map[string]any{"key": "new"}},
			"labels":  append([]string{"cti-agent"}, labels...)}}
	}
	_, c := newFakeJira(t,
		issue("SEC-81", "Supplier: Example Co", supplierLabel, "supplier-unsure"),
		issue("SEC-82", "Something a future lane filed", "cti-futurelane"))
	sc := &scanner{}
	refs := followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)

	if r, ok := refs["supplier:SEC-81"]; !ok || r.Kind != "supplier-request" || r.CVE != "Supplier request" {
		t.Errorf("supplier item: %+v (present %v)", r, ok)
	}
	if r, ok := refs["fleet:SEC-82"]; !ok || r.Kind != "fleet-other" || r.Summary != "Something a future lane filed" {
		t.Errorf("unknown fleet ticket: %+v (present %v)", r, ok)
	}
	if len(sc.calls) != 0 {
		t.Errorf("neither is about a CVE, yet the scanner was asked: %v", sc.calls)
	}
}

// CR-26125: filed as three Amazon Linux package names on 106 hosts. When the
// follow-up comments that the exposure grew, the title follows: the products
// the scanner's titles name for the QIDs on our hosts, and today's count. A
// ticket a person renamed is left alone.
func TestTheTitleFollowsTheExposureComment(t *testing.T) {
	const cve = "CVE-2026-114938"
	filed := cve + " - java-17-amazon-corretto (Amazon Linux), java-21-amazon-corretto (Amazon Linux) - 2 hosts, QDS 95"
	mine := ticket("SEC-7", cve, "indeterminate")
	mine["fields"].(map[string]any)["summary"] = filed
	theirs := ticket("SEC-8", "CVE-2026-114939", "indeterminate")
	theirs["fields"].(map[string]any)["summary"] = "CVE-2026-114939 - Java on the build servers - 2 hosts, QDS 95"
	fj, c := newFakeJira(t, mine, theirs)
	previously(fj, "SEC-7", cve, "host-a", "host-b")
	previously(fj, "SEC-8", "CVE-2026-114939", "host-a", "host-b")
	st := fj.state["SEC-8"]
	st.Summary = "CVE-2026-114939 - Oracle Java SE - 2 hosts, QDS 95" // what the fleet wrote; a person renamed it
	fj.state["SEC-8"] = st

	titles := []string{"Oracle Java SE Critical Patch Update - October 2026", "Amazon Corretto Multiple Vulnerabilities (Windows)"}
	sc := &scanner{answers: map[string]vulnlookup.Result{
		cve: {CVE: cve, Status: vulnlookup.StatusPresent, Source: "qualys", Titles: titles,
			HostCount: 3, Hosts: []string{"host-a", "host-b", "host-c"}, ExternalIDs: []string{"6057627"}},
		"CVE-2026-114939": {CVE: "CVE-2026-114939", Status: vulnlookup.StatusPresent, Source: "qualys", Titles: titles,
			HostCount: 3, Hosts: []string{"host-a", "host-b", "host-c"}, ExternalIDs: []string{"6057627"}},
	}}

	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)

	if len(fj.comments["SEC-7"]) != 1 {
		t.Fatalf("SEC-7 comments = %q, want the exposure comment", fj.comments["SEC-7"])
	}
	want := cve + " - Oracle Java SE, Amazon Corretto - 3 hosts, QDS 95"
	if got := fj.titles["SEC-7"]; got != want {
		t.Errorf("SEC-7 retitled to %q, want %q", got, want)
	}
	if got := fj.state["SEC-7"].Summary; got != want {
		t.Errorf("SEC-7 stored title = %q: the next run cannot tell its own title from a person's", got)
	}
	if got, ok := fj.titles["SEC-8"]; ok {
		t.Errorf("SEC-8 was renamed in Jira and the fleet retitled it anyway: %q", got)
	}
	if len(fj.comments["SEC-8"]) != 1 {
		t.Errorf("SEC-8 still gets its comment: %q", fj.comments["SEC-8"])
	}

	// The dry run says it would retitle, and changes nothing.
	fj2, c2 := newFakeJira(t, mine)
	previously(fj2, "SEC-7", cve, "host-a", "host-b")
	refs := followUp(context.Background(), c2, testCfg, sc.look, map[string]bool{}, time.Now(), false)
	if !strings.Contains(refs[cve].Outcome, "WOULD RETITLE: "+want) || len(fj2.titles) != 0 {
		t.Errorf("dry run outcome = %q, titles = %v", refs[cve].Outcome, fj2.titles)
	}
}

// A Jira that refuses everything cost tickets with nothing in the digest to
// say so (pre-release review, 2026-11-30). The map names each finding that
// qualified and was not taken, and the run still succeeds so the digest goes.
func TestAFindingJiraRefusedIsNamedInTheTicketMap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	c := jira.New(srv.URL, "fleet@example.com", "token")
	withScanner(t, &scanner{answers: map[string]vulnlookup.Result{"CVE-2026-6666": present("host-a")}})
	path := writeEnriched(t, `{"findings":[{"cve":"CVE-2026-6666","status":"PRESENT","priority":"Sev5","kev":1}]}`)

	if rc := doFromEnriched(context.Background(), c, testCfg, path, true, false, false); rc != exitOK {
		t.Errorf("rc = %d: a Jira outage must not stop the digest", rc)
	}
	raw, err := os.ReadFile(TicketMapPath(path))
	if err != nil {
		t.Fatalf("no ticket map written: %v", err)
	}
	var tm TicketMap
	if err := json.Unmarshal(raw, &tm); err != nil {
		t.Fatal(err)
	}
	if len(tm.Failed) != 1 || tm.Failed[0] != "CVE-2026-6666" {
		t.Errorf("failed = %v, want CVE-2026-6666", tm.Failed)
	}
}

// The morning the fleet starts counting only tagged hosts, an open ticket whose
// title and CSV still carry scan-only hosts gets ONE recount comment with the
// corrected count in its title; the morning after, nothing.
func TestAScopeChangeRecountsTheTicketOnce(t *testing.T) {
	const cve = "CVE-2026-114938"
	const scope = "hosts tagged Cloud Agent in Qualys"
	mine := ticket("SEC-7", cve, "indeterminate")
	mine["fields"].(map[string]any)["summary"] = cve + " - Oracle Java SE - 3 hosts, QDS 95"
	fj, c := newFakeJira(t, mine)
	previously(fj, "SEC-7", cve, "host-a", "host-b", "host-c") // counted on every host
	sc := &scanner{answers: map[string]vulnlookup.Result{
		cve: {CVE: cve, Status: vulnlookup.StatusPresent, Source: "qualys", Scope: scope,
			HostCount: 1, Hosts: []string{"host-a"}, ExternalIDs: []string{"6057627"}},
	}}

	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)

	if n := len(fj.comments["SEC-7"]); n != 1 {
		t.Fatalf("SEC-7 got %d comments, want the one recount", n)
	}
	if got := fj.comments["SEC-7"][0]; !strings.Contains(got, "Recounted on "+scope+" only: 1 host(s) (was 3)") {
		t.Errorf("comment = %q", got)
	}
	if got := fj.titles["SEC-7"]; !strings.Contains(got, "1 host") {
		t.Errorf("title = %q, want the recounted host count", got)
	}
	if got := fj.state["SEC-7"].Scope; got != scope {
		t.Errorf("stored scope = %q, want %q", got, scope)
	}

	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	if n := len(fj.comments["SEC-7"]); n != 1 {
		t.Errorf("the next run commented again: %d comments", n)
	}
}

// The ticket names the QIDs on our hosts, not every QID mapped to the CVE.
func TestApplyLookupUsesDetectedQIDs(t *testing.T) {
	f := jira.Finding{CVE: "CVE-2026-1", QIDs: []string{"1", "2", "3"}}
	applyLookup(&f, vulnlookup.Result{
		Status: vulnlookup.StatusPresent, ExternalIDs: []string{"1", "2", "3"},
		DetectedIDs: []string{"2"}, Hosts: []string{"a"}, HostCount: 1,
		HostIDs: map[string][]string{"a": {"2"}},
	})
	if strings.Join(f.QIDs, ",") != "2" || !f.QIDsDetected || len(f.HostQIDs["a"]) != 1 {
		t.Errorf("QIDs %v detected %v hostQIDs %v", f.QIDs, f.QIDsDetected, f.HostQIDs)
	}
	if f.QQL != "vulnerabilities.vulnerability.qid:[2]" {
		t.Errorf("QQL = %q", f.QQL)
	}

	// A provider that cannot say which are detected: the full list, as before.
	g := jira.Finding{CVE: "CVE-2026-1"}
	applyLookup(&g, vulnlookup.Result{Status: vulnlookup.StatusPresent, ExternalIDs: []string{"1", "2"}})
	if strings.Join(g.QIDs, ",") != "1,2" || g.QIDsDetected || g.HostQIDs != nil {
		t.Errorf("fallback: QIDs %v detected %v", g.QIDs, g.QIDsDetected)
	}
}

// scopeEstate is n open tickets that each had two hosts counted under was,
// and a scanner that now finds none of them under now: what a QUALYS_TAG_IDS
// value that no host carries looks like to the follow-up.
func scopeEstate(t *testing.T, n int, was, now string) (*fakeJira, *jira.Client, *scanner) {
	t.Helper()
	var issues []map[string]any
	sc := &scanner{answers: map[string]vulnlookup.Result{}}
	for i := 1; i <= n; i++ {
		issues = append(issues, ticket(fmt.Sprintf("TEST-%d", i), fmt.Sprintf("CVE-2026-%04d", 7000+i), "indeterminate"))
	}
	fj, c := newFakeJira(t, issues...)
	for i := 1; i <= n; i++ {
		key, cve := fmt.Sprintf("TEST-%d", i), fmt.Sprintf("CVE-2026-%04d", 7000+i)
		previously(fj, key, cve, "host-a.example", "host-b.example")
		st := fj.state[key]
		st.Scope = was
		fj.state[key] = st
		sc.answers[cve] = vulnlookup.Result{CVE: cve, Status: vulnlookup.StatusNotPresent, Source: "qualys", Scope: now}
	}
	return fj, c, sc
}

func wroteNothing(t *testing.T, fj *fakeJira) {
	t.Helper()
	for key, cs := range fj.comments {
		if len(cs) != 0 {
			t.Errorf("%s was commented on: %q", key, cs)
		}
	}
	for key, n := range fj.propPuts {
		if n != 0 {
			t.Errorf("%s had its state rewritten %d time(s)", key, n)
		}
	}
}

// A mistyped QUALYS_TAG_IDS matches no host, so every ticket recounts to zero
// on the same morning. Each used to be told "None of the counted hosts are in
// scope any more ... Close this ticket". Now none is, and the run says why.
func TestAScopeThatMatchesNoHostTellsNoTicketToClose(t *testing.T) {
	const wrong = "hosts with Qualys tag ID 999"
	fj, c, sc := scopeEstate(t, 6, "hosts tagged Example Agents in Qualys", wrong)

	var refs map[string]TicketRef
	log := captureStderr(t, func() {
		refs = followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	})

	wroteNothing(t, fj)
	for _, want := range []string{"ERROR: follow-up: the host scope (" + wrong + ") matches no host on any of the 6 re-checked ticket(s)",
		"Check QUALYS_TAG_IDS", "6 left alone because the host scope looks wrong"} {
		if !strings.Contains(log, want) {
			t.Errorf("the log does not say %q:\n%s", want, log)
		}
	}
	if followUpRefusal == "" {
		t.Error("followUpRefusal is empty: the caller cannot tell the run refused")
	}
	// Still listed for the digest, with what happened.
	r := refs["CVE-2026-7001"]
	if r.Key != "TEST-1" || r.Checked || !strings.Contains(r.Outcome, "QUALYS_TAG_IDS") {
		t.Errorf("ref = %+v", r)
	}
}

// The same wrong ID with QUALYS_TAG_LABEL left as it was: the scope's name
// does not change, so each ticket would be told "No detections remain ...
// This ticket can be closed".
func TestAScopeThatMatchesNoHostGivesNoAllClearEither(t *testing.T) {
	const scope = "hosts tagged Example Agents in Qualys"
	fj, c, sc := scopeEstate(t, 5, scope, scope)

	log := captureStderr(t, func() {
		followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	})

	wroteNothing(t, fj)
	if !strings.Contains(log, "Check QUALYS_TAG_IDS") || followUpRefusal == "" {
		t.Errorf("the run did not refuse:\n%s", log)
	}
}

// The refusal reaches the runner as its own exit code, after the ticket map is
// written, so the digest goes out and the operator is told.
func TestAScopeRefusalHasItsOwnExitCode(t *testing.T) {
	_, c, sc := scopeEstate(t, 6, "", "hosts with Qualys tag ID 999")
	withScanner(t, sc)
	path := writeEnriched(t, `{"findings":[]}`)
	for _, forReal := range []bool{true, false} {
		if rc := doFromEnriched(context.Background(), c, testCfg, path, forReal, false, true); rc != exitScope {
			t.Errorf("for real %v: exit %d, want %d", forReal, rc, exitScope)
		}
	}
	if _, err := os.Stat(TicketMapPath(path)); err != nil {
		t.Errorf("the ticket map was not written: %v", err)
	}
}

func TestADryRunPrintsTheSameScopeRefusal(t *testing.T) {
	fj, c, sc := scopeEstate(t, 6, "", "hosts with Qualys tag ID 999")

	log := captureStderr(t, func() {
		followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), false)
	})

	wroteNothing(t, fj)
	if !strings.Contains(log, "ERROR: DRY RUN follow-up: the host scope (hosts with Qualys tag ID 999) matches no host") ||
		!strings.Contains(log, "Check QUALYS_TAG_IDS") {
		t.Errorf("the dry run did not print the refusal:\n%s", log)
	}
	if strings.Contains(log, "WOULD COMMENT") {
		t.Errorf("the dry run still previews the comments it refuses to post:\n%s", log)
	}
	if followUpRefusal == "" {
		t.Error("followUpRefusal is empty after a refused dry run")
	}
}

// One ticket that still has hosts under the scope shows the scope matches real
// machines: the others are told, as before.
func TestAScopeThatStillMatchesAHostGoesAhead(t *testing.T) {
	const scope = "hosts tagged Example Agents in Qualys"
	fj, c, sc := scopeEstate(t, 6, "", scope)
	sc.answers["CVE-2026-7006"] = vulnlookup.Result{CVE: "CVE-2026-7006", Status: vulnlookup.StatusPresent,
		Source: "qualys", Scope: scope, HostCount: 1, Hosts: []string{"host-a.example"}}

	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)

	if followUpRefusal != "" {
		t.Fatalf("refused: %s", followUpRefusal)
	}
	for i := 1; i <= 5; i++ {
		key := fmt.Sprintf("TEST-%d", i)
		if cs := fj.comments[key]; len(cs) != 1 || !strings.Contains(cs[0], "not a fix") {
			t.Errorf("%s comments = %q, want the one change-of-scope comment", key, cs)
		}
	}
	if cs := fj.comments["TEST-6"]; len(cs) != 1 || !strings.Contains(cs[0], "Recounted on") {
		t.Errorf("TEST-6 comments = %q, want the one recount", cs)
	}
}

// A few tickets reaching zero on one day is an ordinary morning, and so is any
// number of them when no scope is set.
func TestTheScopeRefusalNeedsAScopeAndMoreThanAFewTickets(t *testing.T) {
	const scope = "hosts tagged Example Agents in Qualys"
	fj, c, sc := scopeEstate(t, scopeGuardMin-1, scope, scope)
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	if followUpRefusal != "" || len(fj.comments["TEST-1"]) != 1 {
		t.Errorf("%d tickets: refusal %q, comments %q", scopeGuardMin-1, followUpRefusal, fj.comments["TEST-1"])
	}

	fj, c, sc = scopeEstate(t, 8, "", "")
	followUp(context.Background(), c, testCfg, sc.look, map[string]bool{}, time.Now(), true)
	if followUpRefusal != "" {
		t.Errorf("no scope set: refused: %s", followUpRefusal)
	}
	for i := 1; i <= 8; i++ {
		if cs := fj.comments[fmt.Sprintf("TEST-%d", i)]; len(cs) != 1 || !strings.Contains(cs[0], "No detections remain") {
			t.Errorf("TEST-%d comments = %q, want the all-clear", i, cs)
		}
	}
}

func TestScopeLooksWrongCountsOnlyTicketsThatHadHosts(t *testing.T) {
	now := time.Now()
	mk := func(before, after int, scope string) plannedUpdate {
		f := jira.Finding{CVE: "CVE-2026-7100", HostCount: after, Scope: scope}
		var prev *jira.ExposureState
		if before >= 0 {
			prev = &jira.ExposureState{CVE: f.CVE, HostCount: before, HostsKept: true, LastReportedAt: now}
		}
		return plannedUpdate{f: f, prev: prev, plan: planUpdate(jira.Issue{}, prev, f, now)}
	}
	var planned []plannedUpdate
	for i := 0; i < scopeGuardMin; i++ {
		planned = append(planned, mk(3, 0, "hosts with Qualys tag ID 999"))
	}
	// A ticket with no stored state and one that had no hosts say nothing
	// about the scope either way.
	planned = append(planned, mk(-1, 0, "hosts with Qualys tag ID 999"), mk(0, 0, "hosts with Qualys tag ID 999"))
	if scope, zeroed, wrong := scopeLooksWrong(planned); !wrong || zeroed != scopeGuardMin || scope != "hosts with Qualys tag ID 999" {
		t.Errorf("scopeLooksWrong = %q, %d, %v", scope, zeroed, wrong)
	}
	// One that shrank but still has a host: the scope matches something.
	if _, _, wrong := scopeLooksWrong(append(planned, mk(3, 1, "hosts with Qualys tag ID 999"))); wrong {
		t.Error("refused although one ticket still has a host under the scope")
	}
}
