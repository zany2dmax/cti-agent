package iocrecheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeFalcon struct {
	hosts map[string]int
	fail  map[string]bool
	asked []string
}

func (f *fakeFalcon) SeenOn(_ context.Context, v string) (int, error) {
	f.asked = append(f.asked, v)
	if f.fail[v] {
		return 0, errors.New("HTTP 403")
	}
	return f.hosts[v], nil
}

var day0 = time.Date(2026, 12, 16, 8, 45, 0, 0, time.UTC)

func writeReport(t *testing.T, dir, day, body string) {
	t.Helper()
	if err := os.WriteFile(ReportPath(dir, day), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadReadsTheWindowNewestFirstAndRefusesBadValues(t *testing.T) {
	dir := t.TempDir()
	writeReport(t, dir, "2026-12-16", `{"schema":"cti-advisories/1","results":[
		{"message_id":"m3","subject":"Feed weekly\u0007","sender":"feed.example",
		 "indicators_checked":[{"value":"new.example","type":"domain","hosts_seen_on":0},
		                       {"value":"shared.example","type":"domain","hosts_seen_on":0}]}]}`)
	writeReport(t, dir, "2026-12-14", `{"schema":"cti-advisories/1","results":[
		{"message_id":"m1","subject":"Vendor flash","indicators_checked":[
			{"value":"shared.example","type":"domain","hosts_seen_on":2},
			{"value":"203.0.113.9","type":"domain","hosts_seen_on":0},
			{"value":"evil.example; rm -rf /","type":"domain","hosts_seen_on":0},
			{"value":"neg.example","type":"domain","hosts_seen_on":-1}]},
		{"message_id":"m2","subject":"old format","verdicts":{"sightings":[
			{"value":"seen.example","type":"domain","hosts_seen_on":4}]}}]}`)
	writeReport(t, dir, "2026-12-13", `{"schema":"something-else/1","results":[]}`)
	// Outside a 4-day window (today and the 4 days before it).
	writeReport(t, dir, "2026-12-01", `{"schema":"cti-advisories/1","results":[
		{"message_id":"m0","indicators_checked":[{"value":"old.example","type":"domain","hosts_seen_on":0}]}]}`)

	l := Load(dir, 4, day0)
	// Missing: the 15th and the 12th.
	if l.Reports != 2 || l.Missing != 2 || len(l.Unreadable) != 1 || l.Refused != 3 {
		t.Fatalf("reports %d, missing %d, unreadable %q, refused %d; want 2, 2, one, 3",
			l.Reports, l.Missing, l.Unreadable, l.Refused)
	}
	var got []string
	for _, c := range l.Candidates {
		got = append(got, c.Value)
	}
	if strings.Join(got, " ") != "new.example shared.example seen.example" {
		t.Errorf("candidates %q, want newest first and each once", got)
	}
	shared := l.Candidates[1]
	if shared.Baseline != 2 || len(shared.Origins) != 2 {
		t.Errorf("shared.example: baseline %d, %d origins; want the larger count, 2 origins", shared.Baseline, len(shared.Origins))
	}
	if l.Candidates[0].Origins[0].Subject != "Feed weekly" {
		t.Errorf("subject %q: control characters must be dropped", l.Candidates[0].Origins[0].Subject)
	}
}

func TestRunReportsOnlyARiseAndOnlyOnce(t *testing.T) {
	l := Loaded{Candidates: []Candidate{
		{Type: "domain", Value: "quiet.example"},
		{Type: "domain", Value: "now-seen.example"},
		{Type: "domain", Value: "seen-at-triage.example", Baseline: 3},
		{Type: "domain", Value: "spread.example", Baseline: 1},
	}}
	f := &fakeFalcon{hosts: map[string]int{"now-seen.example": 2, "seen-at-triage.example": 3, "spread.example": 5}}
	st := &State{Schema: StateSchema}
	res, err := Run(context.Background(), f, l, st, 30, 100, day0)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.New) != 2 || res.New[0].Value != "now-seen.example" || res.New[1].Value != "spread.example" || res.New[1].Before != 1 {
		t.Fatalf("new = %+v, want now-seen (0 to 2) and spread (1 to 5)", res.New)
	}
	// The next run, same answers: nothing new, still listed as since triage.
	res2, err := Run(context.Background(), f, l, st, 30, 100, day0.Add(4*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.New) != 0 || len(res2.Recent) != 2 {
		t.Errorf("second run: %d new, %d since triage; want 0 and 2", len(res2.New), len(res2.Recent))
	}
	// A further rise is reported again.
	f.hosts["now-seen.example"] = 7
	res3, _ := Run(context.Background(), f, l, st, 30, 100, day0.Add(8*time.Hour))
	if len(res3.New) != 1 || res3.New[0].Before != 2 || res3.New[0].Hosts != 7 {
		t.Errorf("third run new = %+v, want now-seen 2 to 7", res3.New)
	}
	// Past the window, the state forgets it.
	res4, _ := Run(context.Background(), &fakeFalcon{}, Loaded{}, st, 30, 100, day0.AddDate(0, 0, 31))
	if len(res4.Recent) != 0 || len(st.Seen) != 0 {
		t.Errorf("after the window: %d since triage, %d in state; want 0", len(res4.Recent), len(st.Seen))
	}
}

func TestRunCapsLookupsAndFailsWhenEveryLookupFails(t *testing.T) {
	var cs []Candidate
	for _, v := range []string{"a.example", "b.example", "c.example"} {
		cs = append(cs, Candidate{Type: "domain", Value: v})
	}
	f := &fakeFalcon{}
	res, err := Run(context.Background(), f, Loaded{Candidates: cs}, &State{}, 30, 2, day0)
	if err != nil || res.LookedUp != 2 || res.OverCap != 1 || len(f.asked) != 2 {
		t.Errorf("looked up %d, over cap %d, err %v; want 2, 1, nil", res.LookedUp, res.OverCap, err)
	}
	f = &fakeFalcon{fail: map[string]bool{"a.example": true, "b.example": true, "c.example": true}}
	res, err = Run(context.Background(), f, Loaded{Candidates: cs}, &State{}, 30, 10, day0)
	if err == nil || res.Failed != 3 || len(res.Errors) != 1 {
		t.Errorf("every lookup failed: err %v, failed %d, errors %q; want an error, 3, one line", err, res.Failed, res.Errors)
	}
	f.fail["b.example"] = false
	if _, err = Run(context.Background(), f, Loaded{Candidates: cs}, &State{}, 30, 10, day0); err != nil {
		t.Errorf("some lookups worked, so the run is not an error: %v", err)
	}
}

func TestStateRoundTripsAndDropsWhatItDidNotWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st, err := ReadState(path)
	if err != nil || len(st.Seen) != 0 {
		t.Fatalf("a missing state is empty: %v, %v", st, err)
	}
	st.Seen["domain:ok.example"] = Sighting{Value: "ok.example", Type: "domain", Hosts: 2, Noticed: day0}
	st.Seen["domain:wrong-key.example"] = Sighting{Value: "other.example", Type: "domain", Hosts: 2, Noticed: day0}
	st.Seen["ipv4:bad"] = Sighting{Value: "bad", Type: "ipv4", Hosts: 1, Noticed: day0}
	if err := WriteJSON(path, st); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("state mode %v, want 0600", fi.Mode().Perm())
	}
	back, err := ReadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Seen) != 1 || back.Seen["domain:ok.example"].Hosts != 2 {
		t.Errorf("read back %+v, want only ok.example", back.Seen)
	}
	if err := os.WriteFile(path, []byte(`{"schema":"other/1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadState(path); err == nil {
		t.Error("a state with another schema must be refused, not silently reset")
	}
}

// The runs before the morning digest come before today's report: that is
// not a missing day.
func TestTodayWithoutAReportIsNotMissing(t *testing.T) {
	dir := t.TempDir()
	writeReport(t, dir, "2026-12-15", `{"schema":"cti-advisories/1","results":[]}`)
	if l := Load(dir, 1, day0); l.Reports != 1 || l.Missing != 0 {
		t.Fatalf("reports %d, missing %d; want 1, 0", l.Reports, l.Missing)
	}
}
