// cti-falcon checks the fleet's CrowdStrike Falcon API client.
//
//	cti-falcon --check                     # token, then one read per scope
//	cti-falcon --find-app chrome           # do we run it? hosts, versions
//	cti-falcon --find-app "Google Chrome" --exact --vendor "Google LLC"
//	cti-falcon --new-apps 1                # apps first seen today that we never had
//	cti-falcon --fields                    # the field names of one Discover record, no values
//	add --json to any of them for JSON
//	cti-falcon --recheck --reports DIR --out FILE --state FILE [--canary DOMAIN] [--save-state]
//	                                       # look recent advisories' indicators up again
//
// # WHAT IT IS FOR
//
// Advisory triage will read three things from Falcon: the applications we run
// (Assets), which hosts saw an indicator (IOC Management), and which ATT&CK
// techniques our detections fired on (Alerts), plus host details (Hosts).
// Before any of that is built, --check proves the API client works: the base
// URL is the right cloud, the credentials give a token, and each of the four
// Read scopes answers on the exact route the triage will call. A 403 on
// Assets usually means Falcon Discover is not licensed, which decides where
// the inventory comes from.
//
// --check reads with limit=1 and prints counts at most. --find-app and
// --new-apps print application names, versions and host counts, never a host
// name or ID. Every mode revokes its token before it exits.
//
// # SETTINGS
//
// FALCON_BASE_URL, FALCON_CLIENT_ID and FALCON_CLIENT_SECRET, from the
// systemd credentials (or the environment, for a test). There is deliberately no flag for the secret: a
// flag lands in shell history and the process list.
//
// # --recheck
//
// Advisory triage looks each indicator up once, when its advisory arrives.
// --recheck reads the last --days of daily triage reports from --reports
// (each keeps the indicators it looked up), asks Falcon again, and reports
// every indicator now seen on more hosts than the last answer said: at
// triage, or at an earlier re-check (--state). It writes the result to
// --out (cti-ioc-recheck/1), and with --save-state records what it noticed,
// so each is reported once. An indicator on no host before and on one now is
// a NEW SIGHTING (exit 3), which the runner alerts on; a larger count of one
// already on our hosts is a RISE, listed and not alerted. A private address
// (OWN ADDRESS) or a site a hundred hosts already use when it is first looked
// up (BUSY SITE) is listed once and not alerted. --canary names a domain our
// hosts certainly contact: when Falcon says nobody did, the lookups are
// broken and the run fails before it writes anything. Without
// --save-state it changes nothing on disk but --out: a rehearsal. It only
// reads Falcon. run-iocrecheck runs it every 4 hours and tells the operator.
// Exit 0 when nothing new was seen, 3 when something was, 1 on an error
// (including every lookup failing).
//
// Exit 0 when the token and every scope work, 1 when anything fails, 2 on
// bad usage.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/falcon"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/iocrecheck"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

const (
	exitOK    = 0
	exitErr   = 1
	exitUsage = 2
	// exitNew: --recheck ran and saw an indicator that was on no host before.
	exitNew = 3
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// newClient is a seam so the entry point can be tested without Falcon.
var newClient = falcon.New

type report struct {
	Host     string               `json:"host"`
	Region   string               `json:"region"`
	Token    string               `json:"token"`
	TokenErr string               `json:"token_error,omitempty"`
	Scopes   []falcon.ProbeResult `json:"scopes"`
	OK       bool                 `json:"ok"`
}

func run(args []string, stdout, stderr io.Writer) int {
	fleetenv.Load()
	fs := flag.NewFlagSet("cti-falcon", flag.ContinueOnError)
	fs.SetOutput(stderr)
	check := fs.Bool("check", false, "get a token and run one read per scope; prints counts only")
	findApp := fs.String("find-app", "", "list installed applications whose name contains this, with host counts")
	vendor := fs.String("vendor", "", "with --find-app: the vendor must contain this too")
	exact := fs.Bool("exact", false, "with --find-app: name and vendor must match exactly, not contain")
	newApps := fs.Int("new-apps", 0, "list applications first seen in the last N days that the estate never had before")
	fields := fs.Bool("fields", false, "print the field names of one Discover record (no values)")
	maxRows := fs.Int("max-rows", 0, "stop reading after this many records (default 2000 for --find-app, 10000 for --new-apps)")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	timeout := fs.Duration("timeout", 2*time.Minute, "give up after this long (--new-apps and --recheck: at least 15m)")
	recheck := fs.Bool("recheck", false, "look the indicators of the last --days of triage reports up again; report those now seen on more hosts")
	reports := fs.String("reports", "", "with --recheck: the folder holding the daily triage reports (enriched-DAY-advisories.json)")
	days := fs.Int("days", iocrecheck.DefaultDays, fmt.Sprintf("with --recheck: how many days of reports, up to today (1-%d)", iocrecheck.MaxDays))
	maxLookups := fs.Int("max-lookups", iocrecheck.DefaultLookups, fmt.Sprintf("with --recheck: at most this many lookups, newest advisories first (1-%d)", iocrecheck.MaxLookups))
	outFile := fs.String("out", "", "with --recheck: write the result here (cti-ioc-recheck/1)")
	stateFile := fs.String("state", "", "with --recheck: what earlier runs noticed; read always, written only with --save-state")
	canary := fs.String("canary", "", "with --recheck: a domain our hosts certainly contact; fail unless Falcon says at least one did")
	saveState := fs.Bool("save-state", false, "with --recheck: record what this run noticed in --state")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "usage: cti-falcon --check | --find-app NAME [--vendor V] [--exact] | --new-apps DAYS | --fields  [--json] [--max-rows N] [--timeout D]\n       cti-falcon --recheck --reports DIR --out FILE --state FILE [--save-state] [--canary DOMAIN] [--days N] [--max-lookups N] [--timeout D]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	modes := 0
	for _, on := range []bool{*check, *findApp != "", *newApps != 0, *fields, *recheck} {
		if on {
			modes++
		}
	}
	if modes != 1 || fs.NArg() > 0 || *newApps < 0 || *newApps > 90 || *maxRows < 0 ||
		((*vendor != "" || *exact) && *findApp == "") || !recheckFlagsOK(fs, *recheck, *reports, *outFile, *stateFile, *days, *maxLookups, *asJSON) {
		fs.Usage()
		return exitUsage
	}
	logf := func(format string, a ...any) { _, _ = fmt.Fprintf(stderr, "[falcon] "+format+"\n", a...) }

	c, err := newClient(fleetenv.Secret("FALCON_BASE_URL"), fleetenv.Secret("FALCON_CLIENT_ID"), fleetenv.Secret("FALCON_CLIENT_SECRET"))
	if err != nil {
		logf("error  : %v", err)
		logf("set FALCON_BASE_URL, FALCON_CLIENT_ID and FALCON_CLIENT_SECRET as credentials with `sudo cti-agent-secrets set NAME` (RUNBOOK: the CrowdStrike API client)")
		return exitErr
	}

	if *recheck {
		d := *timeout
		if d < 15*time.Minute {
			d = 15 * time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		defer revoke(c, logf)
		return runRecheck(ctx, c, recheckOpts{reports: *reports, out: *outFile, state: *stateFile, save: *saveState, canary: *canary,
			days: *days, maxLookups: *maxLookups}, stdout, logf)
	}
	if *fields {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		defer revoke(c, logf)
		names, err := c.FieldNames(ctx)
		if err != nil {
			logf("error  : %v", err)
			return exitErr
		}
		if *asJSON {
			return writeJSON(stdout, names)
		}
		for _, n := range names {
			_, _ = fmt.Fprintln(stdout, n)
		}
		return exitOK
	}
	if *findApp != "" || *newApps != 0 {
		d := *timeout
		if *newApps != 0 && d < 15*time.Minute {
			d = 15 * time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		defer revoke(c, logf)
		if *findApp != "" {
			return findApps(ctx, c, *findApp, falcon.FindOpts{Vendor: *vendor, Exact: *exact, MaxRows: *maxRows}, *asJSON, stdout, logf)
		}
		return listNewApps(ctx, c, *newApps, *maxRows, *asJSON, stdout, logf)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	rep := report{Host: c.Host(), Region: c.Region()}

	exp, err := c.Token(ctx)
	if err != nil {
		rep.Token, rep.TokenErr = "failed", err.Error()
	} else {
		rep.Token = "ok"
		for _, p := range falcon.Probes {
			rep.Scopes = append(rep.Scopes, c.RunProbe(ctx, p))
		}
		// A fresh context: the probes may have used up the main one, and
		// the token should not be left live either way.
		rctx, rcancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := c.Revoke(rctx); err != nil {
			logf("warn   : %v (the token expires on its own at %s)", err, exp.Format(time.RFC3339))
		}
		rcancel()
	}
	rep.OK = rep.Token == "ok" && len(rep.Scopes) == len(falcon.Probes)
	for _, s := range rep.Scopes {
		if s.Result != falcon.ProbeOK {
			rep.OK = false
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return exitErr
		}
	} else {
		printText(stdout, rep)
	}
	if !rep.OK {
		return exitErr
	}
	return exitOK
}

func printText(w io.Writer, rep report) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	p("cloud  : %s (%s)", rep.Host, rep.Region)
	if rep.Token != "ok" {
		p("token  : FAILED - %s", rep.TokenErr)
		p("result : no scope was checked")
		return
	}
	p("token  : ok")
	ok := 0
	for _, s := range rep.Scopes {
		line := fmt.Sprintf("%-22s %-7s %s", s.Scope, upper(s.Result), s.What)
		if s.Total != nil {
			line += fmt.Sprintf(" (%d in total)", *s.Total)
		}
		p("%s", line)
		if s.Detail != "" {
			p("%22s   %s", "", s.Detail)
		}
		if s.Result == falcon.ProbeOK {
			ok++
		}
	}
	p("result : %d of %d scopes work", ok, len(falcon.Probes))
}

func upper(s string) string {
	switch s {
	case falcon.ProbeOK:
		return "OK"
	case falcon.ProbeDenied:
		return "DENIED"
	}
	return "ERROR"
}

func revoke(c *falcon.Client, logf func(string, ...any)) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := c.Revoke(ctx); err != nil {
		logf("warn   : %v (the token expires on its own)", err)
	}
}

func writeJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return exitErr
	}
	return exitOK
}

func findApps(ctx context.Context, c *falcon.Client, name string, o falcon.FindOpts, asJSON bool, w io.Writer, logf func(string, ...any)) int {
	res, err := c.FindApps(ctx, name, o)
	if err != nil {
		logf("error  : %v", err)
		return exitErr
	}
	if asJSON {
		return writeJSON(w, res)
	}
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	p("filter : %s", res.Filter)
	capped := ""
	if res.Truncated {
		capped = fmt.Sprintf(" - read the first %d, so host counts below are a lower bound (raise --max-rows)", res.Read)
	}
	if res.Total < 0 {
		p("matched: %d records read (the API did not say how many there were)%s", res.Read, capped)
	} else {
		p("matched: %d records%s", res.Total, capped)
	}
	if len(res.Apps) == 0 {
		p("no installed application matched")
		return exitOK
	}
	for _, a := range res.Apps {
		printApp(w, a, "")
	}
	return exitOK
}

func listNewApps(ctx context.Context, c *falcon.Client, days, maxRows int, asJSON bool, w io.Writer, logf func(string, ...any)) int {
	since := now().Add(-time.Duration(days) * 24 * time.Hour)
	rep, err := c.NewApps(ctx, since, falcon.NewAppsOpts{MaxRows: maxRows})
	if err != nil {
		logf("error  : %v", err)
		return exitErr
	}
	if asJSON {
		return writeJSON(w, rep)
	}
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	p("window : since %s (%d days)", rep.Since.Format(time.RFC3339), days)
	if rep.Total < 0 {
		p("records: %d read (the API did not say how many there were)", rep.Read)
	} else {
		p("records: %d first seen in the window, %d read", rep.Total, rep.Read)
	}
	if rep.Truncated {
		share := "an unknown share"
		if rep.Total > 0 {
			share = fmt.Sprintf("%d%%", rep.Read*100/rep.Total)
		}
		p("WARNING: INCOMPLETE - only %s of the window's records were read. Apps first", share)
		p("         seen in the rest are missing from every list below. Use a shorter")
		p("         window (--new-apps 1) or raise --max-rows.")
	}
	p("new to the estate: %d", len(rep.New))
	for _, a := range rep.New {
		printApp(w, a.AppSummary, "  ")
	}
	if len(rep.NotChecked) > 0 {
		p("not checked: %d - treat as possibly new (%s)", len(rep.NotChecked), reasons(rep.Reasons))
		for _, a := range rep.NotChecked {
			printApp(w, a.AppSummary, "  ")
		}
	}
	p("seen before: %d applications (updates, or new hosts for something we already run; %d matched only at another version)",
		rep.SeenBefore, rep.SeenAsOtherVersion)
	if rep.ByType > 0 {
		p("browser extensions: %d checked by name among extensions (included in the counts above)", rep.ByType)
	}
	if len(rep.SuspiciousKnown) > 0 {
		p("ALREADY IN THE ESTATE BUT FLAGGED SUSPICIOUS BY FALCON: %d", len(rep.SuspiciousKnown))
		for _, a := range rep.SuspiciousKnown {
			printApp(w, a.AppSummary, "  ")
		}
	}
	return exitOK
}

// now is a seam for --new-apps' window.
var now = time.Now

func printApp(w io.Writer, a falcon.AppSummary, indent string) {
	// Names come from Discover, and anyone who can install software on an
	// endpoint chooses them: no control character reaches the terminal.
	name := safelog.LineMax(a.Name, 120)
	if a.Vendor != "" {
		name = safelog.LineMax(a.Vendor, 80) + " / " + name
	}
	extra := ""
	if a.NoHost > 0 {
		extra = fmt.Sprintf(", plus %d record(s) naming no host", a.NoHost)
	}
	if t := strings.TrimSpace(a.SoftwareType); t != "" && !strings.EqualFold(t, "application") {
		extra += " [" + safelog.LineMax(t, 40) + "]"
	}
	_, _ = fmt.Fprintf(w, "%s%s - %d host(s)%s\n", indent, name, a.Hosts, extra)
	if a.Suspicious > 0 || a.SuspiciousNoHost > 0 {
		_, _ = fmt.Fprintf(w, "%s    SUSPICIOUS: Falcon flags it on %d host(s)", indent, a.Suspicious)
		if a.SuspiciousNoHost > 0 {
			_, _ = fmt.Fprintf(w, " and %d record(s) naming no host", a.SuspiciousNoHost)
		}
		_, _ = fmt.Fprintln(w)
	}
	_, _ = fmt.Fprintf(w, "%s    versions : %s\n", indent, top(a.Versions, 5))
	_, _ = fmt.Fprintf(w, "%s    platforms: %s\n", indent, top(a.Platforms, 5))
	// The host lines are printed only when Falcon said something: an all-
	// "unknown" line is noise.
	for _, l := range []struct {
		label string
		m     map[string]int
	}{{"host type", a.HostTypes}, {"exposure ", a.Exposure}, {"critical.", a.Criticality}} {
		if known(l.m) {
			_, _ = fmt.Fprintf(w, "%s    %s: %s\n", indent, l.label, top(l.m, 4))
		}
	}
}

// top prints the n largest entries of a count map, "value (count)".
func top(m map[string]int, n int) string {
	type kv struct {
		k string
		v int
	}
	xs := make([]kv, 0, len(m))
	for k, v := range m {
		xs = append(xs, kv{k, v})
	}
	sort.Slice(xs, func(i, j int) bool {
		if xs[i].v != xs[j].v {
			return xs[i].v > xs[j].v
		}
		return xs[i].k < xs[j].k
	})
	parts := []string{}
	for i, x := range xs {
		if i == n {
			parts = append(parts, fmt.Sprintf("+%d more", len(xs)-n))
			break
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", safelog.LineMax(x.k, 60), x.v))
	}
	return strings.Join(parts, ", ")
}

// reasons spells out why applications were not checked.
func reasons(m map[string]int) string {
	words := map[string]string{
		falcon.ReasonNoVendor: "no vendor",
		falcon.ReasonOverCap:  "over the check cap",
		falcon.ReasonRefused:  "a name a lookup cannot carry",
		falcon.ReasonRejected: "the API rejected the lookup",
	}
	var parts []string
	for _, k := range []string{falcon.ReasonNoVendor, falcon.ReasonOverCap, falcon.ReasonRefused, falcon.ReasonRejected} {
		if m[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", m[k], words[k]))
		}
	}
	return strings.Join(parts, ", ")
}

// known: the map holds something other than "unknown".
func known(m map[string]int) bool {
	for k := range m {
		if k != "unknown" {
			return true
		}
	}
	return false
}
