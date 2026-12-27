package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/zany2dmax/cti-agent/internal/defender"
	"github.com/zany2dmax/cti-agent/internal/emailkit"
	"github.com/zany2dmax/cti-agent/internal/health"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

// SECURITY ALERTS (cti-defender --alerts; alerts design D18 to D29)
//
//	cti-defender --alerts --out r.html --text-out r.txt --subject-out r.subject --state-out r.state.json --tickets-out t.json
//	cti-defender --alerts --commit-state r.state.json
//	cti-defender --alerts --stamp-tickets refs.json --out r.html --text-out r.txt
//
// Every 15 minutes (its own timer): the alerts Defender for Cloud raised in
// the last DEFENDER_ALERTS_LOOKBACK_DAYS, at DEFENDER_ALERT_MIN_SEVERITY or
// above. A report is written only when an alert is new, reopened, or closed
// in Defender. The alert state is state/defender-alerts.json; the path state
// is read (never written) to say whether the alert's VM is on an attack path.
//
// The alert run writes no health report: the lane has one, written by the
// path run, which reads this run's state for alerts_stale and
// alerts_unreadable. A failed read exits non-zero, so the unit's failure
// alert fires.

// alertsStaleAfter: three missed 15-minute runs.
const alertsStaleAfter = 45 * time.Minute

type alertOptions struct {
	options
	pathsState string
	minSev     string
	lookback   int
}

func alertSettings() (string, int, error) {
	minSev := defender.NormAlertSeverity(firstNonEmpty(os.Getenv("DEFENDER_ALERT_MIN_SEVERITY"), "High"))
	if minSev == "" {
		return "", 0, fmt.Errorf("DEFENDER_ALERT_MIN_SEVERITY %q is not Informational, Low, Medium or High",
			safelog.LineMax(os.Getenv("DEFENDER_ALERT_MIN_SEVERITY"), 30))
	}
	raw := firstNonEmpty(os.Getenv("DEFENDER_ALERTS_LOOKBACK_DAYS"), "7")
	days, err := strconv.Atoi(raw)
	if err != nil || days < 1 || days > 30 {
		return "", 0, fmt.Errorf("DEFENDER_ALERTS_LOOKBACK_DAYS %q is not a number of days from 1 to 30", safelog.LineMax(raw, 30))
	}
	return minSev, days, nil
}

// alertData is everything one alert run read.
type alertData struct {
	alerts     []defender.Alert
	problems   []string
	containers []defender.Container
	vms        []defender.VM
}

func readAlerts(ctx context.Context, src querier, subs []string, days int, withVMs bool) (alertData, error) {
	var d alertData
	q, err := defender.AlertsQuery(days)
	if err != nil {
		return d, err
	}
	rows, err := src.query(ctx, "alerts", q, subs, 1000)
	if err != nil {
		return d, fmt.Errorf("security alerts: %w", err)
	}
	d.alerts, d.problems = defender.ParseAlerts(rows)
	if rows, err = src.query(ctx, "containers", defender.ContainersQuery, subs, 1000); err != nil {
		return d, fmt.Errorf("subscriptions and resource groups: %w", err)
	}
	d.containers = defender.ParseContainers(rows)
	if !withVMs {
		return d, nil
	}
	ids := defender.AlertVMIDs(d.alerts)
	if len(ids) == 0 {
		return d, nil
	}
	qs, err := defender.VMsQueries(ids)
	if err != nil {
		return d, err
	}
	for _, q := range qs {
		rows, err := src.query(ctx, "vms", q, subs, 1000)
		if err != nil {
			return d, fmt.Errorf("VMs: %w", err)
		}
		d.vms = append(d.vms, defender.ParseVMs(rows)...)
	}
	return d, nil
}

// checkAlerts is --check's alerts line: can the app read alerts, and how many
// are there by severity.
func checkAlerts(ctx context.Context, src querier, subs []string) int {
	_, days, err := alertSettings()
	if err != nil {
		fmt.Printf("FAIL: %s\n", safelog.Line(err.Error()))
		return exitErr
	}
	d, err := readAlerts(ctx, src, subs, days, false)
	if err != nil {
		fmt.Printf("FAIL: %s\n", safelog.Line(err.Error()))
		return exitErr
	}
	by := map[string]int{}
	open, hidden := 0, 0
	for _, a := range d.alerts {
		by[a.Severity]++
		if a.Open() {
			open++
		}
		if a.Masked {
			hidden++
		}
	}
	fmt.Printf("OK: %d security alerts in the last %d days (%d still open): High %d, Medium %d, Low %d, Informational %d\n",
		len(d.alerts), days, open, by["High"], by["Medium"], by["Low"], by["Informational"])
	if hidden > 0 {
		fmt.Printf("  %d of them have their details masked by Microsoft for this app (the reports say so and link to the portal)\n", hidden)
	}
	if len(d.problems) > 0 {
		fmt.Printf("  %d alert rows did not parse; the first: %s\n", len(d.problems), safelog.Line(d.problems[0]))
	}
	return exitOK
}

func doAlerts(ctx context.Context, src querier, o alertOptions) int {
	now := time.Now()
	d, err := readAlerts(ctx, src, o.subs, o.lookback, true)
	if err != nil {
		return die("could not read Defender for Cloud alerts: %s", safelog.Line(err.Error()))
	}
	subs := map[string]bool{}
	for _, c := range d.containers {
		if c.Kind == "subscription" {
			subs[c.Subscription] = true
		}
	}
	if len(subs) == 0 {
		return die("signed in, but the app can read no subscription (is Reader on the management group still assigned?)")
	}
	for _, p := range d.problems {
		logf("warn   : %s", safelog.Line(p))
	}
	prev, err := defender.LoadAlertState(o.statePath, now)
	if err != nil {
		return die("alert state %s: %s (fix or move it aside; starting fresh would re-mail every open alert)",
			safelog.Line(o.statePath), safelog.Line(err.Error()))
	}
	x := defender.AlertContext{VMs: map[string]defender.VM{}, Paths: map[string]string{}}
	for _, vm := range d.vms {
		x.VMs[vm.ID] = vm
	}
	if o.pathsState != "" {
		ps, perr := defender.LoadState(o.pathsState, now)
		if perr != nil {
			logf("warn   : path state unreadable, so no alert says whether its VM is on an attack path: %s", safelog.Line(perr.Error()))
		} else {
			x.Paths = defender.PathLines(ps)
		}
	}
	changes, next := defender.DiffAlerts(prev, d.alerts, o.minSev, d.problems, now)
	defender.MarkAlertsEmailed(next, changes, now)
	rep := defender.AlertReport{Changes: changes, Context: x, Generated: now, TicketSlot: o.ticketSlot}

	org := emailkit.Org()
	subject := rep.Subject()
	htmlBody, text := "", ""
	if subject != "" {
		htmlBody, text = rep.HTML(org), rep.Text(org)
	}
	for _, w := range []struct{ path, body string }{
		{o.out, htmlBody}, {o.textOut, text}, {o.subjectOut, subjectLine(subject)},
	} {
		if err := os.WriteFile(w.path, []byte(w.body), 0o600); err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
	}
	if o.ticketsOut != "" {
		window := time.Duration(o.lookback+1) * 24 * time.Hour
		tf := defender.AlertTickets(next, d.alerts, x, window, now)
		if err := defender.WriteAlertTickets(o.ticketsOut, tf); err != nil {
			return die("--tickets-out: %s", safelog.Line(err.Error()))
		}
	}
	if err := defender.SaveAlertState(o.stateOut, next, now); err != nil {
		return die("--state-out: %s", safelog.Line(err.Error()))
	}
	counts := map[defender.AlertChangeKind]int{}
	for _, c := range changes {
		counts[c.Kind]++
	}
	by := map[string]int{}
	for _, a := range d.alerts {
		by[a.Severity]++
	}
	// Counts only: the journal never names a host.
	logf("done   : %d alerts in %d days (High %d, Medium %d, Low %d, Informational %d); at %s or above: new %d, reopened %d, resolved %d, dismissed %d",
		len(d.alerts), o.lookback, by["High"], by["Medium"], by["Low"], by["Informational"], o.minSev,
		counts[defender.AlertNew], counts[defender.AlertReopened], counts[defender.AlertClosedRes], counts[defender.AlertClosedDis])
	return exitOK
}

func doCommitAlerts(from, to string) int {
	now := time.Now()
	if _, err := os.Stat(from); err != nil {
		return die("--commit-state %s: %s", safelog.Line(from), safelog.Line(err.Error()))
	}
	s, err := defender.LoadAlertState(from, now)
	if err != nil {
		return die("--commit-state %s: %s", safelog.Line(from), safelog.Line(err.Error()))
	}
	if err := defender.SaveAlertState(to, s, now); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	logf("state  : %d alerts recorded", len(s.Alerts))
	return exitOK
}

func doStampAlerts(refsPath, htmlPath, textPath string) int {
	if htmlPath == "" || textPath == "" {
		logf("error  : --stamp-tickets needs --out and --text-out (the report to stamp)")
		return exitUsage
	}
	htmlBody, err := os.ReadFile(htmlPath) // #nosec G304 -- operator-supplied report path
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	text, err := os.ReadFile(textPath) // #nosec G304 -- operator-supplied report path
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	refs, rerr := defender.ReadAlertRefs(refsPath)
	why := ""
	if rerr != nil {
		refs, why = nil, "the Jira step did not report"
		logf("warn   : ticket refs %s: %s", safelog.Line(refsPath), safelog.Line(rerr.Error()))
	}
	h, t := defender.StampAlerts(string(htmlBody), string(text), refs, why)
	for _, w := range []struct{ path, body string }{{htmlPath, h}, {textPath, t}} {
		if err := os.WriteFile(w.path, []byte(w.body), 0o600); err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
	}
	return exitOK
}

// alertHealth adds the alert run's gaps to the path run's health report: the
// alert state not written for alertsStaleAfter (the alert timer stopped or
// keeps failing), or rows its last run could not read. No alert state file
// means the alert timer was never turned on: no gap.
func alertHealth(r *health.Report, path string, now time.Time) {
	if path == "" {
		return
	}
	s, err := defender.LoadAlertState(path, now)
	if err != nil {
		r.Add("Defender alerts", "", "alerts_unreadable", "the alert state could not be read: "+err.Error())
		return
	}
	if _, serr := os.Stat(path); errors.Is(serr, os.ErrNotExist) {
		return
	}
	if age := now.Sub(s.LastRun); age > alertsStaleAfter {
		r.Add("Defender alerts", "", "alerts_stale",
			fmt.Sprintf("the alert run last finished %s ago (every 15 minutes expected)", age.Round(time.Minute)))
	}
	for _, p := range s.Problems {
		r.Add("Defender alerts", "", "alerts_unreadable", p)
	}
}
