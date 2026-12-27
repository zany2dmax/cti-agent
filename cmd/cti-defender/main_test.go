package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/defender"
	"github.com/zany2dmax/cti-agent/internal/health"
)

// The fixtures are internal/defender's: real row shapes, invented IDs.
const fixtures = "../../internal/defender/testdata/arg"

func TestSubscriptionsSetting(t *testing.T) {
	got, err := subscriptions(" 11111111-2222-3333-4444-555555555555, 66666666-7777-8888-9999-000000000000 ")
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v err %v", got, err)
	}
	if _, err := subscriptions("prod"); err == nil {
		t.Fatal("a name was accepted as a subscription ID")
	}
	if got, err := subscriptions(""); err != nil || got != nil {
		t.Fatalf("empty: %v %v", got, err)
	}
}

func opts(t *testing.T, dir string) options {
	return options{
		out: filepath.Join(dir, "r.html"), textOut: filepath.Join(dir, "r.txt"), subjectOut: filepath.Join(dir, "r.subject"),
		statePath: filepath.Join(dir, "state.json"), stateOut: filepath.Join(dir, "next.json"),
		healthOut: filepath.Join(dir, "health.json"), gapsPath: filepath.Join(dir, "no-gaps.txt"), minRisk: "High",
	}
}

func TestAReportThenAQuietRunAfterTheCommit(t *testing.T) {
	t.Setenv("FLEET_HOME", t.TempDir()) // no KEV catalog: reported, not fatal
	dir := t.TempDir()
	o := opts(t, dir)
	src := saved{dir: fixtures}
	if rc := doReport(context.Background(), src, o); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	subj, _ := os.ReadFile(o.subjectOut)
	if !strings.HasPrefix(string(subj), "Defender: VM-WEB-01 is internet-exposed (RDP 3389/TCP open to any address)") {
		t.Fatalf("subject %q", subj)
	}
	for _, p := range []string{o.out, o.textOut, o.subjectOut, o.stateOut, o.healthOut} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", filepath.Base(p), fi, err)
		}
	}
	txt, _ := os.ReadFile(o.textOut)
	if !strings.Contains(string(txt), "KEV: not checked") {
		t.Fatal("an unreadable KEV catalog was not said in the report")
	}
	hr, err := health.Read(o.healthOut)
	if err != nil {
		t.Fatal(err)
	}
	if hr.Of != 2 || hr.Covered != 1 || !hasGap(hr, "no_cspm") || !hasGap(hr, "kev_unavailable") {
		t.Fatalf("health: %+v", hr)
	}

	// Not committed (the send failed): the next run reports the path again.
	if rc := doReport(context.Background(), src, o); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	if subj, _ := os.ReadFile(o.subjectOut); len(subj) == 0 {
		t.Fatal("an unsent path was treated as reported")
	}
	if rc := doCommit(o.stateOut, o.statePath); rc != exitOK {
		t.Fatalf("commit rc %d", rc)
	}
	if rc := doReport(context.Background(), src, o); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	if subj, _ := os.ReadFile(o.subjectOut); len(subj) != 0 {
		t.Fatalf("an unchanged path was reported again: %q", subj)
	}
}

func hasGap(r health.Report, kind string) bool {
	for _, g := range r.Gaps {
		if g.Kind == kind {
			return true
		}
	}
	return false
}

type failing struct{}

func (failing) query(context.Context, string, string, []string, int) ([]json.RawMessage, error) {
	return nil, os.ErrDeadlineExceeded
}

func TestAnAzureFailureFailsTheRunAndTheHealthReportSaysSo(t *testing.T) {
	dir := t.TempDir()
	o := opts(t, dir)
	if rc := doReport(context.Background(), failing{}, o); rc != exitErr {
		t.Fatalf("rc %d", rc)
	}
	hr, err := health.Read(o.healthOut)
	if err != nil || hr.Error == "" {
		t.Fatalf("health %+v err %v", hr, err)
	}
}

func TestNoReadableSubscriptionIsAFailureNotAQuietRun(t *testing.T) {
	dir := t.TempDir()
	o := opts(t, dir)
	if rc := doReport(context.Background(), saved{dir: t.TempDir()}, o); rc != exitErr {
		t.Fatalf("rc %d", rc)
	}
}

func TestCheckCountsWhatTheAppCanRead(t *testing.T) {
	if rc := doCheck(context.Background(), saved{dir: fixtures}, nil); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	if rc := doCheck(context.Background(), saved{dir: fixtures}, []string{"99999999-9999-9999-9999-999999999999"}); rc != exitErr {
		t.Fatalf("an unreadable named subscription passed: rc %d", rc)
	}
}

// --tickets-out lists the path for cti-jira, --ticket-slot leaves its line,
// and --stamp-tickets fills it from cti-jira's answer, or says it has none.
func TestTicketsOutAndStamp(t *testing.T) {
	t.Setenv("FLEET_HOME", t.TempDir())
	dir := t.TempDir()
	o := opts(t, dir)
	o.ticketsOut, o.ticketSlot = filepath.Join(dir, "tickets.json"), true
	if rc := doReport(context.Background(), saved{dir: fixtures}, o); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	tf, err := defender.ReadTickets(o.ticketsOut)
	if err != nil || len(tf.Open) != 1 || !tf.KEVUnavailable {
		t.Fatalf("tickets: %+v %v", tf, err)
	}
	refs := filepath.Join(dir, "refs.json")
	b, _ := json.Marshal(map[string]any{"paths": map[string]any{tf.Open[0].ID: map[string]string{
		"action": "unchanged", "key": "SEC-5", "url": "https://example.atlassian.net/browse/SEC-5", "status": "In Progress"}}})
	_ = os.WriteFile(refs, b, 0o600)
	if rc := doStamp(refs, o.out, o.textOut); rc != exitOK {
		t.Fatalf("stamp rc %d", rc)
	}
	txt, _ := os.ReadFile(o.textOut)
	if !strings.Contains(string(txt), "SEC-5, In Progress") || strings.Contains(string(txt), "CTIDEFENDERTICKETSLOT") {
		t.Fatalf("stamped text:\n%s", txt)
	}

	// cti-jira died before writing: each line says so; the report still goes.
	if rc := doReport(context.Background(), saved{dir: fixtures}, o); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	if rc := doStamp(filepath.Join(dir, "missing.json"), o.out, o.textOut); rc != exitOK {
		t.Fatalf("stamp rc %d", rc)
	}
	if txt, _ := os.ReadFile(o.textOut); !strings.Contains(string(txt), "status unavailable") {
		t.Fatalf("missing refs:\n%s", txt)
	}
}

// The alert run: a High alert on a VM that is also on an attack path is
// mailed and ticketed; Medium and Low are not; after the commit a rerun is
// quiet; the path run's health report says when the alert run stopped.
func TestAlertsReportCommitQuietAndHealth(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FLEET_HOME", home)
	dir := t.TempDir()
	src := saved{dir: fixtures}

	// The path run first, so the alert can say its VM is on an attack path.
	po := opts(t, dir)
	if rc := doReport(context.Background(), src, po); rc != exitOK {
		t.Fatalf("path rc %d", rc)
	}
	if rc := doCommit(po.stateOut, po.statePath); rc != exitOK {
		t.Fatalf("path commit rc %d", rc)
	}

	o := alertOptions{options: options{
		out: filepath.Join(dir, "a.html"), textOut: filepath.Join(dir, "a.txt"), subjectOut: filepath.Join(dir, "a.subject"),
		statePath: filepath.Join(dir, "alerts.json"), stateOut: filepath.Join(dir, "alerts-next.json"),
		ticketsOut: filepath.Join(dir, "a-tickets.json"), ticketSlot: true,
	}, pathsState: po.statePath, minSev: "High", lookback: 7}
	if rc := doAlerts(context.Background(), src, o); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	subj, _ := os.ReadFile(o.subjectOut)
	if strings.TrimSpace(string(subj)) != "Defender ALERT: High: Potential SQL Injection on vm-web-01" {
		t.Fatalf("subject %q", subj)
	}
	txt, _ := os.ReadFile(o.textOut)
	for _, want := range []string{"On an attack path: YES", "198[.]51[.]100[.]23", "Use parameterized queries.", "Power state: deallocated"} {
		if !strings.Contains(string(txt), want) {
			t.Errorf("text has no %q:\n%s", want, txt)
		}
	}
	if strings.Contains(string(txt), "Suspicious login") || strings.Contains(string(txt), "Storage anomaly") {
		t.Error("a Medium or Low alert was mailed")
	}
	tf, err := defender.ReadAlertTickets(o.ticketsOut)
	if err != nil || len(tf.Groups) != 1 || !tf.Groups[0].Open {
		t.Fatalf("tickets %+v %v", tf, err)
	}
	if rc := doCommitAlerts(o.stateOut, o.statePath); rc != exitOK {
		t.Fatalf("commit rc %d", rc)
	}
	if rc := doAlerts(context.Background(), src, o); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	if subj, _ := os.ReadFile(o.subjectOut); len(subj) != 0 {
		t.Fatalf("an unchanged alert was mailed again: %q", subj)
	}

	// Health: fresh alert state, no gap; an old one is alerts_stale; none at all is no gap.
	hr := health.New(lane, time.Now())
	alertHealth(&hr, o.statePath, time.Now())
	if hasGap(hr, "alerts_stale") || hasGap(hr, "alerts_unreadable") {
		t.Fatalf("fresh state gave gaps: %+v", hr.Gaps)
	}
	hr = health.New(lane, time.Now())
	alertHealth(&hr, o.statePath, time.Now().Add(2*time.Hour))
	if !hasGap(hr, "alerts_stale") {
		t.Fatalf("a stopped alert run was not reported: %+v", hr.Gaps)
	}
	hr = health.New(lane, time.Now())
	alertHealth(&hr, filepath.Join(dir, "never.json"), time.Now())
	if len(hr.Gaps) != 0 {
		t.Fatalf("no alert state (timer never on) gave gaps: %+v", hr.Gaps)
	}
}

func TestAlertSettings(t *testing.T) {
	t.Setenv("DEFENDER_ALERT_MIN_SEVERITY", "")
	t.Setenv("DEFENDER_ALERTS_LOOKBACK_DAYS", "")
	if sev, days, err := alertSettings(); err != nil || sev != "High" || days != 7 {
		t.Fatalf("defaults: %q %d %v", sev, days, err)
	}
	t.Setenv("DEFENDER_ALERT_MIN_SEVERITY", "severe")
	if _, _, err := alertSettings(); err == nil {
		t.Fatal("an unknown severity was accepted")
	}
	t.Setenv("DEFENDER_ALERT_MIN_SEVERITY", "medium")
	t.Setenv("DEFENDER_ALERTS_LOOKBACK_DAYS", "90")
	if _, _, err := alertSettings(); err == nil {
		t.Fatal("a 90-day lookback was accepted")
	}
}

func TestCheckAlertsLine(t *testing.T) {
	if rc := checkAlerts(context.Background(), saved{dir: fixtures}, nil); rc != exitOK {
		t.Fatalf("rc %d", rc)
	}
	if rc := checkAlerts(context.Background(), failing{}, nil); rc != exitErr {
		t.Fatalf("a failed alert read passed --check: rc %d", rc)
	}
}
