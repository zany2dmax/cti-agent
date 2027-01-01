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

// Only a rise from no host is a new sighting, the result the runner
// escalates. A rise from some hosts is recorded and listed, never escalated:
// a busy domain's count rises every run.
func TestRunEscalatesOnlyARiseFromZeroAndOnlyOnce(t *testing.T) {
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
	if len(res.New) != 1 || res.New[0].Value != "now-seen.example" || res.New[0].Before != 0 || !res.New[0].Lead {
		t.Fatalf("new = %+v, want only now-seen (0 to 2), a lead", res.New)
	}
	if len(res.Rises) != 1 || res.Rises[0].Value != "spread.example" || res.Rises[0].Before != 1 || res.Rises[0].Hosts != 5 || res.Rises[0].Lead {
		t.Fatalf("rises = %+v, want only spread (1 to 5), not a lead", res.Rises)
	}
	// The next run, same answers: nothing new, still listed as since triage.
	res2, err := Run(context.Background(), f, l, st, 30, 100, day0.Add(4*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.New) != 0 || len(res2.Rises) != 0 || len(res2.Recent) != 2 {
		t.Errorf("second run: %d new, %d rises, %d since triage; want 0, 0 and 2", len(res2.New), len(res2.Rises), len(res2.Recent))
	}
	// A further rise is listed, still a lead, and not escalated again.
	f.hosts["now-seen.example"] = 7
	f.hosts["spread.example"] = 6
	res3, _ := Run(context.Background(), f, l, st, 30, 100, day0.Add(8*time.Hour))
	if len(res3.New) != 0 || len(res3.Rises) != 2 || res3.Rises[0].Before != 2 || res3.Rises[0].Hosts != 7 || !res3.Rises[0].Lead ||
		res3.Rises[1].Before != 5 || res3.Rises[1].Lead {
		t.Errorf("third run: new %+v, rises %+v; want no new, now-seen 2 to 7 (a lead) and spread 5 to 6", res3.New, res3.Rises)
	}
	// Past the window, the state forgets it.
	res4, _ := Run(context.Background(), &fakeFalcon{}, Loaded{}, st, 30, 100, day0.AddDate(0, 0, 31))
	if len(res4.Recent) != 0 || len(st.Seen) != 0 {
		t.Errorf("after the window: %d since triage, %d in state; want 0", len(res4.Recent), len(st.Seen))
	}
}

// Mail anyone can send, naming busy domains: every run finds one more host,
// and no run escalates.
func TestABusyDomainNeverEscalates(t *testing.T) {
	var cs []Candidate
	hosts := map[string]int{}
	for _, v := range []string{"busy-a.example", "busy-b.example", "busy-c.example"} {
		cs = append(cs, Candidate{Type: "domain", Value: v, Baseline: 480})
		hosts[v] = 480
	}
	f, st := &fakeFalcon{hosts: hosts}, &State{Schema: StateSchema}
	for run := 1; run <= 6; run++ {
		for v := range hosts {
			hosts[v]++
		}
		res, err := Run(context.Background(), f, Loaded{Candidates: cs}, st, 30, 100, day0.Add(time.Duration(run)*4*time.Hour))
		if err != nil || len(res.New) != 0 || len(res.Rises) != 3 {
			t.Fatalf("run %d: err %v, %d new, %d rises; want none new and 3 rises", run, err, len(res.New), len(res.Rises))
		}
	}
}

// Indicators from an authenticated threat-intel sender are looked up first,
// so a flood from anyone else cannot push them past the lookup cap.
func TestTrustedSendersIndicatorsAreLookedUpFirst(t *testing.T) {
	dir := t.TempDir()
	// The flood is newer than the feed's advisory.
	writeReport(t, dir, "2026-12-16", `{"schema":"cti-advisories/1","results":[
		{"message_id":"f1","subject":"flood","sender":"anyone.example","trusted_sender":false,"indicators_checked":[
			{"value":"flood-1.example","type":"domain","hosts_seen_on":0},
			{"value":"flood-2.example","type":"domain","hosts_seen_on":0},
			{"value":"both.example","type":"domain","hosts_seen_on":0}]}]}`)
	writeReport(t, dir, "2026-12-15", `{"schema":"cti-advisories/1","results":[
		{"message_id":"f0","subject":"older flood","indicators_checked":[
			{"value":"flood-0.example","type":"domain","hosts_seen_on":0}]},
		{"message_id":"t1","subject":"Feed weekly","sender":"feed.example","trusted_sender":true,"indicators_checked":[
			{"value":"c2.example","type":"domain","hosts_seen_on":0},
			{"value":"both.example","type":"domain","hosts_seen_on":0}]}]}`)
	l := Load(dir, 2, day0)
	var got []string
	for _, c := range l.Candidates {
		got = append(got, c.Value)
	}
	if strings.Join(got, " ") != "both.example c2.example flood-1.example flood-2.example flood-0.example" {
		t.Fatalf("candidates %q, want the feed's two first, then the rest newest first", got)
	}
	f := &fakeFalcon{hosts: map[string]int{"c2.example": 1}}
	res, err := Run(context.Background(), f, l, &State{}, 30, 2, day0)
	if err != nil || strings.Join(f.asked, " ") != "both.example c2.example" || res.OverCap != 3 || len(res.New) != 1 {
		t.Errorf("asked %q, over cap %d, new %+v, err %v; want the feed's two asked, 3 over the cap, c2 new", f.asked, res.OverCap, res.New, err)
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
	// Written before "lead" was recorded: a rise from no host is one.
	st.Seen["domain:ok.example"] = Sighting{Value: "ok.example", Type: "domain", Hosts: 2, Noticed: day0}
	st.Seen["domain:rise.example"] = Sighting{Value: "rise.example", Type: "domain", Hosts: 9, Before: 4, Noticed: day0}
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
	if len(back.Seen) != 2 || back.Seen["domain:ok.example"].Hosts != 2 || !back.Seen["domain:ok.example"].Lead ||
		back.Seen["domain:rise.example"].Lead {
		t.Errorf("read back %+v, want only ok.example (a lead) and rise.example (not one)", back.Seen)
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

// The December 30, 2026 alert: five skimmer addresses among our own addresses
// and a busy site. Only the five are leads; the rest is listed once.
func TestOurOwnAddressesAndBusySitesAreListedNotEscalated(t *testing.T) {
	dir := t.TempDir()
	writeReport(t, dir, "2026-12-16", `{"schema":"cti-advisories/1","results":[
		{"message_id":"m1","subject":"Feed daily","trusted_sender":true,"indicators_checked":[
			{"value":"skim.example","type":"domain","hosts_seen_on":0,"context":"Domains: checkout skimmer"},
			{"value":"missed.example","type":"domain","hosts_seen_on":0,"not_looked_up":"over the cap of 25 indicator lookups"},
			{"value":"failed.example","type":"domain","hosts_seen_on":0,"lookup_error":"HTTP 500"},
			{"value":"cdn.example","type":"domain","hosts_seen_on":0,"lookup_error":"HTTP 500"},
			{"value":"172.16.4.9","type":"ipv4","hosts_seen_on":0}]}]}`)
	l := Load(dir, 1, day0)
	f := &fakeFalcon{hosts: map[string]int{"skim.example": 10, "missed.example": 1, "cdn.example": 100, "172.16.4.9": 57}}
	st := &State{Schema: StateSchema}
	res, err := Run(context.Background(), f, l, st, 30, 100, day0)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.New) != 2 || res.New[0].Value != "skim.example" || res.New[0].Context != "Domains: checkout skimmer" || res.New[0].FirstLook ||
		res.New[1].Value != "missed.example" || !res.New[1].FirstLook {
		t.Fatalf("new = %+v, want skim (looked up before) and missed (not)", res.New)
	}
	if len(res.Ordinary) != 2 || res.Ordinary[0].Group != "common" || res.Ordinary[1].Group != "own" || res.Ordinary[1].Lead || len(res.Recent) != 4 {
		t.Fatalf("ordinary = %+v, %d since triage; want the busy site and our address, 4", res.Ordinary, len(res.Recent))
	}
	// Their counts move every run: never news again, through a saved state.
	path := filepath.Join(dir, "state.json")
	if err := WriteJSON(path, st); err != nil {
		t.Fatal(err)
	}
	if st, err = ReadState(path); err != nil {
		t.Fatal(err)
	}
	f.hosts["172.16.4.9"], f.hosts["cdn.example"] = 60, 130
	res, _ = Run(context.Background(), f, l, st, 30, 100, day0.Add(4*time.Hour))
	if len(res.New)+len(res.Ordinary)+len(res.Rises) != 0 {
		t.Errorf("second run: %+v %+v %+v, want nothing", res.New, res.Ordinary, res.Rises)
	}
}
