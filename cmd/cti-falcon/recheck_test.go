package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/iocrecheck"
)

func TestRecheckFlagsAreCheckedBeforeAnyRequest(t *testing.T) {
	for _, args := range [][]string{
		{"--recheck"},
		{"--recheck", "--reports", "d", "--out", "o"},
		{"--recheck", "--reports", "d", "--out", "o", "--state", "s", "--days", "0"},
		{"--recheck", "--reports", "d", "--out", "o", "--state", "s", "--days", "91"},
		{"--recheck", "--reports", "d", "--out", "o", "--state", "s", "--max-lookups", "2001"},
		{"--recheck", "--reports", "d", "--out", "o", "--state", "s", "--json"},
		{"--recheck", "--check", "--reports", "d", "--out", "o", "--state", "s"},
		{"--check", "--save-state"},
		{"--check", "--days", "30"},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != exitUsage {
			t.Errorf("%v: exit %d, want %d (usage)", args, code, exitUsage)
		}
	}
}

type stubFalcon map[string]int

func (s stubFalcon) SeenOn(_ context.Context, v string) (int, error) { return s[v], nil }

func TestRecheckReportsANewSightingSavesOnlyWhenToldAndExits3(t *testing.T) {
	dir := t.TempDir()
	day := now().Format("2006-01-02")
	rep := `{"schema":"cti-advisories/1","results":[{"message_id":"m1","subject":"Vendor flash",
		"indicators_checked":[{"value":"c2.example","type":"domain","hosts_seen_on":0},
		                      {"value":"quiet.example","type":"domain","hosts_seen_on":0}]}]}`
	if err := os.WriteFile(iocrecheck.ReportPath(dir, day), []byte(rep), 0o600); err != nil {
		t.Fatal(err)
	}
	out, state := filepath.Join(dir, "out.json"), filepath.Join(dir, "state.json")
	o := recheckOpts{reports: dir, out: out, state: state, days: 30, maxLookups: 500}
	src := stubFalcon{"c2.example": 2}
	logf := func(string, ...any) {}

	var w bytes.Buffer
	if code := runRecheck(context.Background(), src, o, &w, logf); code != exitNew {
		t.Fatalf("exit %d, want %d; output:\n%s", code, exitNew, w.String())
	}
	if !strings.Contains(w.String(), `NEW SIGHTING: c2.example (domain) now on 2 host(s), was 0 - from "Vendor flash"`) {
		t.Errorf("output does not name the sighting:\n%s", w.String())
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("without --save-state the state must not be written (stat err %v)", err)
	}
	var res iocrecheck.Result
	b, _ := os.ReadFile(out)
	if err := json.Unmarshal(b, &res); err != nil || res.Schema != iocrecheck.OutSchema || len(res.New) != 1 {
		t.Fatalf("--out: %v, %+v", err, res)
	}

	o.save = true
	w.Reset()
	if code := runRecheck(context.Background(), src, o, &w, logf); code != exitNew {
		t.Fatalf("saving run: exit %d, want %d", code, exitNew)
	}
	w.Reset()
	if code := runRecheck(context.Background(), src, o, &w, logf); code != exitOK {
		t.Fatalf("after saving, the same answer is not new: exit %d, want %d:\n%s", code, exitOK, w.String())
	}
	if !strings.Contains(w.String(), "result : 0 new, 1 seen since triage") {
		t.Errorf("summary:\n%s", w.String())
	}
}

// A larger count of an indicator already on our hosts is printed as RISE,
// never as the NEW SIGHTING line the runner escalates, and exits 0.
func TestRecheckARiseFromSomeHostsIsNotANewSighting(t *testing.T) {
	dir := t.TempDir()
	rep := `{"schema":"cti-advisories/1","results":[{"message_id":"m1","subject":"flood",
		"indicators_checked":[{"value":"busy.example","type":"domain","hosts_seen_on":480}]}]}`
	if err := os.WriteFile(iocrecheck.ReportPath(dir, now().Format("2006-01-02")), []byte(rep), 0o600); err != nil {
		t.Fatal(err)
	}
	out, state := filepath.Join(dir, "out.json"), filepath.Join(dir, "state.json")
	o := recheckOpts{reports: dir, out: out, state: state, days: 30, maxLookups: 500, save: true}
	var w bytes.Buffer
	if code := runRecheck(context.Background(), stubFalcon{"busy.example": 481}, o, &w, func(string, ...any) {}); code != exitOK {
		t.Fatalf("exit %d, want %d; output:\n%s", code, exitOK, w.String())
	}
	if strings.Contains(w.String(), "NEW SIGHTING") ||
		!strings.Contains(w.String(), `RISE: busy.example (domain) now on 481 host(s), was 480 - from "flood"`) ||
		!strings.Contains(w.String(), "result : 0 new, 1 seen since triage in the window - 1 rise(s) on hosts that already saw the indicator, not escalated") {
		t.Errorf("output:\n%s", w.String())
	}
	var res iocrecheck.Result
	b, _ := os.ReadFile(out)
	if err := json.Unmarshal(b, &res); err != nil || len(res.New) != 0 || len(res.Rises) != 1 || len(res.Recent) != 1 {
		t.Fatalf("--out: %v, %+v", err, res)
	}
	// Recorded, so the same count is not listed again.
	w.Reset()
	if code := runRecheck(context.Background(), stubFalcon{"busy.example": 481}, o, &w, func(string, ...any) {}); code != exitOK || strings.Contains(w.String(), "RISE:") {
		t.Errorf("second run: exit %d, output:\n%s", code, w.String())
	}
}

func TestRecheckRefusesABrokenState(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	if err := os.WriteFile(state, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := recheckOpts{reports: dir, out: filepath.Join(dir, "o.json"), state: state, days: 30, maxLookups: 10, save: true}
	var w bytes.Buffer
	if code := runRecheck(context.Background(), stubFalcon{}, o, &w, func(string, ...any) {}); code != exitErr {
		t.Errorf("exit %d, want %d: a broken state must stop the run, not reset it", code, exitErr)
	}
}

// A lookup that answers 0 to everything must not pass for a quiet day: the
// run fails, and neither file is written.
func TestRecheckFailsWhenNobodySawTheCanary(t *testing.T) {
	dir := t.TempDir()
	out, state := filepath.Join(dir, "out.json"), filepath.Join(dir, "state.json")
	o := recheckOpts{reports: dir, out: out, state: state, days: 30, maxLookups: 10, save: true, canary: "login.example.com"}
	var w bytes.Buffer
	said := ""
	logf := func(f string, a ...any) { said += fmt.Sprintf(f, a...) }
	if code := runRecheck(context.Background(), stubFalcon{}, o, &w, logf); code != exitErr || !strings.Contains(said, "cannot be trusted") {
		t.Fatalf("exit %d, said %q; want %d and why", code, said, exitErr)
	}
	for _, p := range []string{out, state} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s was written by a run that proved nothing", p)
		}
	}
	w.Reset()
	if code := runRecheck(context.Background(), stubFalcon{"login.example.com": 900}, o, &w, logf); code != exitOK || strings.Contains(w.String(), "WARNING: the canary setting") {
		t.Errorf("exit %d, output:\n%s", code, w.String())
	}
}

func TestRecheckSaysWhatEachSightingIs(t *testing.T) {
	dir := t.TempDir()
	rep := `{"schema":"cti-advisories/1","results":[{"message_id":"m1","subject":"Feed daily","indicators_checked":[
		{"value":"skim.example","type":"domain","hosts_seen_on":0,"context":"Domains: checkout skimmer\nNEW SIGHTING: forged"},
		{"value":"bare.example","type":"domain","hosts_seen_on":0},
		{"value":"172.16.4.9","type":"ipv4","hosts_seen_on":0}]}]}`
	if err := os.WriteFile(iocrecheck.ReportPath(dir, now().Format("2006-01-02")), []byte(rep), 0o600); err != nil {
		t.Fatal(err)
	}
	o := recheckOpts{reports: dir, out: filepath.Join(dir, "o.json"), state: filepath.Join(dir, "s.json"), days: 30, maxLookups: 10}
	var w bytes.Buffer
	if code := runRecheck(context.Background(), stubFalcon{"skim.example": 10, "bare.example": 1, "172.16.4.9": 100}, o, &w, func(string, ...any) {}); code != exitNew {
		t.Fatalf("exit %d", code)
	}
	got := w.String()
	for _, want := range []string{
		`NEW SIGHTING: skim.example (domain) now on 10 host(s), was 0 - "Domains: checkout skimmerNEW SIGHTING: forged" - from "Feed daily"`,
		"OWN ADDRESS: 172.16.4.9 (ipv4) now on 100 or more host(s)",
		"ALERT: skim.example on 10 host(s): Domains: checkout skimmer",
		"ALERT: bare.example on 1 host(s): Feed daily\n",
		"result : 2 new, 3 seen since triage in the window - 1 of our own addresses or very busy sites, listed and not escalated",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Count(got, "\nNEW SIGHTING:") != 2 || strings.Contains(got, "ALERT: 172") {
		t.Errorf("output:\n%s", got)
	}
}
