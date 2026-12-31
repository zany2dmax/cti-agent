// cti-appreport fetches the DAST scanner's own report for each application,
// zipped, for cti-jira to attach to the application's ticket.
//
//	cti-appreport --list-ids                                # every web app id in the scanner; one API call
//	cti-appreport --check                                   # credentials + rate-limit headers
//	cti-appreport --app-id 1234 --dump-request              # the request body, nothing sent
//	cti-appreport --app-id 1234 --out-dir /tmp/r            # one report: create, poll, download, delete
//	cti-appreport --probe-findings 1234 > probe.xml         # verbose finding fields, redacted
//	cti-appreport --tickets T.json --only-ref P.json --out-dir D   # the weekly run
//	cti-appreport --deliveries D.json --out-dir R                  # the owners lane, daily
//	cti-appreport --owner-report 1234 --out-dir /tmp/r      # one owner report, to look at; nothing sent
//
// # ONE INTERFACE, ANY SCANNER
//
// The scanner is chosen by APPSCAN_REPORT_PROVIDER (default qualys-was) and
// reached only through appscan.ReportFetcher. Supporting Invicti or Wiz is a
// package implementing that interface and one case in reportProvider below;
// cti-jira and the runner do not change.
//
// # IT DOES NOT WRITE TO JIRA
//
// Same split as cti-appscan: this talks to the scanner and writes files;
// cti-jira --appscan-reports reads them. A report fetched here reaches a
// ticket only if reports.json lists it.
//
// # IT SPENDS THE SHARED QUALYS API BUDGET
//
// Each report is about five calls. The client reads Qualys's rate-limit
// headers on every response (internal/qualysrl): it waits out a short
// refusal, gives way when only QUALYS_RL_RESERVE calls are left, and the
// weekly run asks only for the applications whose ticket will be filed or
// commented (--only-ref), never for unchanged ones.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/zany2dmax/cti-agent/internal/appscan"
	"github.com/zany2dmax/cti-agent/internal/appscan/qualys"
	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/emailkit"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/qualysrl"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

const (
	exitOK  = 0
	exitErr = 1
)

func main() { os.Exit(run()) }

func logf(format string, a ...any) {
	_, _ = fmt.Fprintf(os.Stderr, "[appreport] "+format+"\n", a...)
}

func die(format string, a ...any) int {
	logf("error  : "+format, a...)
	return exitErr
}

// Optional extras a provider may offer for testing. Not part of
// appscan.ReportFetcher: a scanner without them still attaches reports.
type checker interface {
	Check(ctx context.Context) (int, error)
}

type prober interface {
	ProbeFindings(ctx context.Context, appID string, n int) ([]byte, error)
}

type requestDumper interface {
	ReportRequestBody(req appscan.ReportRequest, name string) string
	SetReportTemplate(t string)
}

func run() int {
	check := flag.Bool("check", false,
		"make one cheap authenticated call, print the scanner's rate-limit position, and exit")
	appID := flag.String("app-id", "", "fetch the report for this one web application id (a test)")
	appName := flag.String("app-name", "", "with --app-id: the name used in messages and the report title")
	tickets := flag.String("tickets", "",
		"fetch a report for every application in this cti-appscan --tickets-out file that "+
			"has findings and was not skipped")
	onlyRef := flag.String("only-ref", "",
		"with --tickets: a cti-jira --ref-out preview; fetch only the applications whose "+
			"ticket would be filed or commented (would-create, would-comment)")
	outDir := flag.String("out-dir", "",
		"write each report (<label>.zip) and reports.json here, 0600; created 0700 if missing")
	maxReports := flag.Int("max-reports", 30,
		"fetch at most this many reports in one run; the rest are listed as not fetched")
	keep := flag.Bool("keep", false, "leave each report in the scanner instead of deleting it (debugging)")
	timeout := flag.Duration("timeout", 10*time.Minute, "give up on one report after this long")
	dump := flag.Bool("dump-request", false, "with --app-id: print the request that creates the report, send nothing")
	requestFile := flag.String("request-file", "",
		"send this create-report body instead of the built-in one ({{APP_ID}} and {{NAME}} "+
			"are filled in) - for correcting a field name while probing, without a rebuild")
	ownerReport := flag.String("owner-report", "",
		"build the owner report for this one web application id from the scanner's API and write it "+
			"to --out-dir, then exit: a preview of the attachment the owners lane sends; nothing is mailed or recorded")
	probe := flag.String("probe-findings", "",
		"print the scanner's verbose finding search for this web application id (3 open "+
			"vulnerabilities), with Cookie, Set-Cookie and Authorization redacted, and exit")
	listIDs := flag.Bool("list-ids", false,
		"print the id and name of every web application the scanner defines (one API call), with "+
			"its findings from the weekly tickets file when that is under 8 days old, and exit; with "+
			"--tickets FILE, that file only - no scanner calls, no credentials")
	deliveries := flag.String("deliveries", "",
		"the owners lane: build the owner report from the scanner's API (one finding search per "+
			"application, one knowledge-base lookup per 1,000 kinds of finding) for every application in this "+
			"cti-appscan --deliveries-out file that is not held, and write each covering email "+
			"beside it in --out-dir with send.tsv and held.tsv for the runner")
	noFetch := flag.Bool("no-fetch", false,
		"with --deliveries: write the covering emails without fetching any report (a dry run)")
	flag.Parse()

	fleetenv.Load()
	if *listIDs && *tickets != "" {
		return doListIDs(*tickets)
	}
	if *deliveries != "" && *noFetch {
		if *outDir == "" {
			return die("--deliveries needs --out-dir")
		}
		return doDeliveries(context.Background(), nil, *deliveries, *outDir, *maxReports, *timeout)
	}
	// The scanner's settings only: no mailbox, no Jira.
	cfg, err := config.LoadVulnLookup()
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	if err := qualys.UsePlatform(cfg.QualysBaseURL, os.Getenv("QUALYS_PORTAL_HOSTS")); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}

	fetcher, err := reportProvider(cfg)
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	if *listIDs {
		lister, ok := fetcher.(appscan.AppLister)
		if !ok {
			return die("--list-ids: the %s provider cannot list its applications; name a tickets file with --tickets", fetcher.Name())
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		apps, err := lister.Apps(ctx)
		if err != nil {
			return die("--list-ids: %s", safelog.Line(err.Error()))
		}
		tf, path := recentTickets(time.Now())
		fmt.Print(listApps(apps, tf, path))
		return exitOK
	}
	if *requestFile != "" {
		d, ok := fetcher.(requestDumper)
		if !ok {
			return die("--request-file: the %s provider does not take a request body", fetcher.Name())
		}
		// #nosec G304 G703 -- an operator-supplied test file
		b, err := os.ReadFile(*requestFile)
		if err != nil {
			return die("--request-file: %s", safelog.Line(err.Error()))
		}
		d.SetReportTemplate(string(b))
	}
	defer func() {
		if rr, ok := fetcher.(appscan.RateReporter); ok {
			logf("api    : %s", safelog.Line(rr.RateStatus()))
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()

	switch {
	case *dump:
		if *appID == "" {
			return die("--dump-request needs --app-id")
		}
		d, ok := fetcher.(requestDumper)
		if !ok {
			return die("the %s provider has no request body to show", fetcher.Name())
		}
		fmt.Println(d.ReportRequestBody(appscan.ReportRequest{AppID: *appID, App: *appName},
			"cti-agent "+*appName+" "+time.Now().UTC().Format("2006-01-02")))
		return exitOK

	case *check:
		c, ok := fetcher.(checker)
		if !ok {
			return die("the %s provider has no --check", fetcher.Name())
		}
		n, err := c.Check(ctx)
		if err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
		fmt.Printf("%s: credentials work; %d web application(s) defined\n", fetcher.Name(), n)
		if rr, ok := fetcher.(appscan.RateReporter); ok {
			fmt.Printf("api budget: %s\n", rr.RateStatus())
		}
		return exitOK

	case *ownerReport != "":
		if *outDir == "" {
			return die("--owner-report needs --out-dir")
		}
		src, ok := fetcher.(appscan.OwnerReportSource)
		if !ok {
			return die("the %s report provider cannot build the owner report", fetcher.Name())
		}
		return previewOwnerReport(ctx, src, strings.TrimSpace(*ownerReport), *appName, *outDir, *timeout)

	case *probe != "":
		p, ok := fetcher.(prober)
		if !ok {
			return die("the %s provider has no --probe-findings", fetcher.Name())
		}
		body, err := p.ProbeFindings(ctx, *probe, 3)
		if err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
		logf("note   : redacted, but still evidence from our own application - keep the output 0600 and off tickets")
		fmt.Println(appscan.RedactURL(appscan.Redact(string(body))))
		return exitOK

	case *appID != "":
		if *outDir == "" {
			return die("--app-id needs --out-dir")
		}
		key := "id:" + strings.TrimSpace(*appID)
		name := *appName
		if name == "" {
			name = "web app " + *appID
		}
		m, failed := fetchAll(ctx, fetcher, *outDir, []target{{key: key, id: *appID, name: name}},
			1, *keep, *timeout)
		if failed > 0 {
			return die("the report was not fetched: %s", safelog.Line(m.Failed[key]))
		}
		r := m.Reports[key]
		fmt.Printf("%s: %d bytes in %s/%s (scanner report id %s%s)\n", name, r.Bytes, *outDir, r.File,
			r.RemoteID, map[bool]string{true: ", left in the scanner", false: ", deleted from the scanner"}[r.Kept])
		return exitOK

	case *deliveries != "":
		if *outDir == "" {
			return die("--deliveries needs --out-dir")
		}
		src, ok := fetcher.(appscan.OwnerReportSource)
		if !ok {
			return die("the %s report provider cannot build the owner report (it needs an "+
				"appscan.OwnerReportSource)", fetcher.Name())
		}
		return doDeliveries(ctx, src, *deliveries, *outDir, *maxReports, *timeout)

	case *tickets != "":
		if *outDir == "" {
			return die("--tickets needs --out-dir")
		}
		targets, err := ticketTargets(*tickets, *onlyRef)
		if err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
		logf("plan   : %d application(s) need a report", len(targets))
		_, failed := fetchAll(ctx, fetcher, *outDir, targets, *maxReports, *keep, *timeout)
		if failed > 0 {
			// Not fatal: each ticket still carries every finding, and says
			// nothing about an attachment that is not there.
			logf("warn   : %d report(s) not fetched - those tickets go out without one", failed)
		}
		return exitOK
	}
	flag.Usage()
	return exitErr
}

// reportProvider is the one place a scanner is chosen. To add one: implement
// appscan.ReportFetcher in its own package and add a case here.
func reportProvider(cfg config.Config) (appscan.ReportFetcher, error) {
	name := strings.ToLower(strings.TrimSpace(os.Getenv("APPSCAN_REPORT_PROVIDER")))
	switch name {
	case "", "qualys-was", "qualys":
		if cfg.QualysBaseURL == "" || cfg.QualysUsername == "" || cfg.QualysPassword == "" {
			return nil, errors.New("QUALYS_BASE_URL, QUALYS_USERNAME and QUALYS_PASSWORD must be set " +
				"for the qualys-was report provider")
		}
		return qualys.NewAPI(cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword), nil
	}
	return nil, fmt.Errorf("APPSCAN_REPORT_PROVIDER=%q is not a report provider this build knows "+
		"(known: qualys-was). A new scanner implements appscan.ReportFetcher and is added in "+
		"cmd/cti-appreport reportProvider", name)
}

type target struct{ key, id, name string }

// ticketTargets is the applications that need a report this week.
func ticketTargets(ticketsPath, refPath string) ([]target, error) {
	// #nosec G304 G703 -- the runner's own --tickets-out file
	b, err := os.ReadFile(ticketsPath)
	if err != nil {
		return nil, err
	}
	var tf appscan.TicketsFile
	if err := json.Unmarshal(b, &tf); err != nil {
		return nil, fmt.Errorf("%s is not a cti-appscan tickets file: %w", ticketsPath, err)
	}
	var want map[string]bool
	if refPath != "" {
		// #nosec G304 G703 -- the runner's own cti-jira --ref-out file
		rb, err := os.ReadFile(refPath)
		if err != nil {
			return nil, err
		}
		var refs struct {
			Apps map[string]struct {
				Action string `json:"action"`
			} `json:"apps"`
		}
		if err := json.Unmarshal(rb, &refs); err != nil {
			return nil, fmt.Errorf("%s is not a cti-jira --ref-out file: %w", refPath, err)
		}
		want = map[string]bool{}
		for k, r := range refs.Apps {
			if r.Action == "would-create" || r.Action == "would-comment" {
				want[k] = true
			}
		}
	}
	var out []target
	for _, t := range tf.Tickets {
		if t.Skip != "" || len(t.Findings) == 0 || strings.TrimSpace(t.AppID) == "" {
			continue
		}
		if want != nil && !want[t.Key] {
			continue
		}
		out = append(out, target{key: t.Key, id: t.AppID, name: t.App})
	}
	return out, nil
}

// fetchAll fetches each target's report in turn and writes the manifest. It
// stops early - listing the rest as not fetched - once the scanner's budget
// is reserved for the other lanes.
func fetchAll(ctx context.Context, f appscan.ReportFetcher, dir string, targets []target,
	max int, keep bool, timeout time.Duration) (appscan.ReportsManifest, int) {

	m := appscan.ReportsManifest{Generated: time.Now().UTC(), Provider: f.Name(),
		Reports: map[string]appscan.Report{}, Failed: map[string]string{}}
	// #nosec G703 -- the operator's --out-dir
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		// MkdirAll leaves an existing directory's mode alone.
		err = os.Chmod(dir, 0o700) // #nosec G302 G703 -- a directory, owner-only
	}
	if err != nil {
		for _, t := range targets {
			m.Failed[t.key] = "could not create the reports directory"
		}
		logf("error  : %s", safelog.Line(err.Error()))
		return m, len(targets)
	}
	stop := ""
	for i, t := range targets {
		name := safelog.Line(t.name)
		switch {
		case stop != "":
			m.Failed[t.key] = stop
			continue
		case i >= max:
			m.Failed[t.key] = fmt.Sprintf("over --max-reports %d", max)
			continue
		}
		start := time.Now()
		r, err := f.AppReport(ctx, appscan.ReportRequest{AppID: t.id, App: t.name, Keep: keep, Timeout: timeout})
		if err == nil {
			r, err = appscan.WriteReport(dir, t.key, r)
		}
		if err != nil {
			m.Failed[t.key] = err.Error()
			logf("warn   : %s: no report - %s", name, safelog.Line(err.Error()))
			if errors.Is(err, qualysrl.ErrBudget) || ctx.Err() != nil {
				stop = "not attempted: " + err.Error()
			}
			continue
		}
		m.Reports[t.key] = r
		logf("report : %s: %d KB in %s", name, r.Bytes>>10, time.Since(start).Round(time.Second))
	}
	if err := appscan.WriteManifest(dir, m); err != nil {
		logf("error  : writing %s: %s", appscan.ManifestName, safelog.Line(err.Error()))
	}
	return m, len(m.Failed)
}

// ticketsFileRE is the weekly run's tickets file - not its -ref-, -plan- or
// -preview- siblings.
var ticketsFileRE = regexp.MustCompile(`^appscan-tickets-\d{4}-\d{2}-\d{2}\.json$`)

// newestTicketsFile is the most recent weekly tickets file in the state
// directory. The date is in the name, so the newest name is the newest run.
func newestTicketsFile(stateDir string) (string, error) {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && ticketsFileRE.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("no appscan-tickets-<date>.json in %s - has run-appscan run since "+
			"application tickets were added? (a real run writes one there; a --dry-run writes its own under "+
			"$FLEET_HOME/dryrun/appscan/ - pass that with --tickets)", stateDir)
	}
	sort.Strings(names)
	return filepath.Join(stateDir, names[len(names)-1]), nil
}

// doListIDs prints the ids to try --app-id with. From the weekly run's own
// file, so it costs no API calls and needs no credentials.
func doListIDs(path string) int {
	if path == "" {
		home := os.Getenv("FLEET_HOME")
		if home == "" {
			return die("FLEET_HOME is not set - run it as `sudo cti-agent cti-appreport --list-ids`, " +
				"or name the file with --tickets")
		}
		var err error
		if path, err = newestTicketsFile(filepath.Join(home, "state")); err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
	}
	// #nosec G304 G703 -- the runner's own tickets file, or one the operator named
	b, err := os.ReadFile(path)
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	var tf appscan.TicketsFile
	if err := json.Unmarshal(b, &tf); err != nil {
		return die("%s is not a cti-appscan tickets file: %s", safelog.Line(path), safelog.Line(err.Error()))
	}
	fmt.Print(listIDs(tf, path))
	return exitOK
}

// ticketsMaxAge is how old the weekly tickets file may be and still give
// --list-ids its counts: the run is weekly, so a file older than this is not
// last week's. With tickets off no file is written at all, and the newest
// one can be months old.
const ticketsMaxAge = 8 * 24 * time.Hour

// recentTickets is the newest weekly tickets file, if it is under
// ticketsMaxAge old, and its name; or a zero file and the reason there are no
// counts.
func recentTickets(now time.Time) (appscan.TicketsFile, string) {
	const why = "no counts: no weekly tickets file in the last 8 days (one is written only when the AppSec lane files tickets)"
	home := os.Getenv("FLEET_HOME")
	if home == "" {
		return appscan.TicketsFile{}, why
	}
	path, err := newestTicketsFile(filepath.Join(home, "state"))
	if err != nil {
		return appscan.TicketsFile{}, why
	}
	// #nosec G304 G703 -- the runner's own tickets file
	b, err := os.ReadFile(path)
	if err != nil {
		return appscan.TicketsFile{}, why
	}
	var tf appscan.TicketsFile
	if json.Unmarshal(b, &tf) != nil || now.Sub(tf.Generated) > ticketsMaxAge {
		return appscan.TicketsFile{}, why
	}
	return tf, "findings from " + filepath.Base(path) + " (written " + tf.Generated.UTC().Format("2006-01-02") + ")"
}

// listApps is --list-ids: every application the scanner defines, the ids to
// try --app-id with, and the week's findings where there are any.
func listApps(apps []appscan.App, tf appscan.TicketsFile, source string) string {
	byID := map[string]appscan.AppTicket{}
	for _, t := range tf.Tickets {
		byID[strings.TrimSpace(t.AppID)] = t
	}
	sorted := append([]appscan.App(nil), apps...)
	sort.SliceStable(sorted, func(i, j int) bool { return strings.ToLower(sorted[i].Name) < strings.ToLower(sorted[j].Name) })
	var b strings.Builder
	fmt.Fprintf(&b, "From the scanner: %d web application(s); %s\n\n", len(sorted), source)
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "APP ID\tTO FIX\tPOTENTIAL\tAPPLICATION")
	for _, a := range sorted {
		fix, pot := "-", "-"
		if t, ok := byID[strings.TrimSpace(a.ID)]; ok {
			confirmed, potential := appscan.Split(t.Findings)
			fix, pot = fmt.Sprint(len(confirmed)), fmt.Sprint(len(potential))
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", safelog.Line(a.ID), fix, pot, safelog.Line(a.Name))
	}
	_ = w.Flush()
	b.WriteString("\nTry one with:\n  sudo cti-agent cti-appreport --app-id <APP ID> --out-dir /tmp/report\n")
	return b.String()
}

func listIDs(tf appscan.TicketsFile, path string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "From %s (written %s)\n\n", filepath.Base(path), tf.Generated.UTC().Format("2006-01-02 15:04 UTC"))
	ts := append([]appscan.AppTicket(nil), tf.Tickets...)
	sort.SliceStable(ts, func(i, j int) bool { return strings.ToLower(ts[i].App) < strings.ToLower(ts[j].App) })
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "APP ID\tTO FIX\tPOTENTIAL\tREPORT?\tAPPLICATION")
	ready := 0
	for _, t := range ts {
		confirmed, potential := appscan.Split(t.Findings)
		id := strings.TrimSpace(t.AppID)
		state := "yes"
		switch {
		case id == "":
			id, state = "-", "no id"
		case t.Skip != "":
			state = "skipped this week"
		case len(t.Findings) == 0:
			state = "nothing to attach"
		default:
			ready++
		}
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\n", safelog.Line(id), len(confirmed), len(potential),
			state, safelog.Line(t.App))
	}
	_ = w.Flush()
	fmt.Fprintf(&b, "\n%d of %d application(s) would get a report. Try one with:\n"+
		"  sudo cti-agent cti-appreport --app-id <APP ID> --dump-request\n", ready, len(ts))
	return b.String()
}

// previewOwnerReport builds one application's owner report and covering email
// in outDir through the same path as the daily run, and sends nothing.
//
// The delivery is marked NoNotice: a preview has no scan notice behind it, so
// the covering email's severity tiles are counted from the findings the
// report is built from, the way the daily run does for a scan with no
// notice. Without it the email went out with no counts while the attached
// report showed them (seen on a hand-sent report, 2026-12-06).
func previewOwnerReport(ctx context.Context, src appscan.OwnerReportSource, id, name, outDir string, timeout time.Duration) int {
	if name == "" {
		name = "web app " + id
	}
	d := appscan.Delivery{Key: "id:" + id, AppID: id, App: name, NoNotice: true}
	df := appscan.DeliveriesFile{Generated: time.Now().UTC(), Deliveries: []appscan.Delivery{d}}
	plan := filepath.Join(outDir, "owner-report-plan.json")
	// #nosec G301 G703 -- owner-only, the operator's --out-dir
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	if err := appscan.WriteOwnerFile(outDir, filepath.Base(plan), df.JSON()); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	// The same path as the daily run, so the preview is the attachment.
	if rc := doDeliveries(ctx, src, plan, outDir, 1, timeout); rc != exitOK {
		return rc
	}
	_ = os.Remove(plan) // #nosec G703 -- the file written just above
	fmt.Printf("owner report for %s: in %s/%s/ (mail.html is the covering email; nothing was sent)\n",
		safelog.Line(name), outDir, d.Label())
	return exitOK
}

// doDeliveries prepares the owners lane's mail. For each application to send:
// the fleet's own report (appscan.RenderOwnerReport, built from the scanner's
// API) and the covering email, in a directory of its own; one send.tsv row
// per application ready to go, and held.tsv for the ones the runner should
// record as dealt with without sending. A report that could not be built
// gets no row in either, so tomorrow's run tries it again. src nil means a
// dry run: nothing is fetched.
//
// API calls, which share the Qualys budget with the weekly: one finding
// search per application (all kinds, verbose, paged only past 100 findings),
// then ONE knowledge-base lookup for every application's findings together
// (sent as a POST, 1,000 kinds of finding per call, so a run makes one).
// The scanner's own report used to cost about five calls each.
func doDeliveries(ctx context.Context, src appscan.OwnerReportSource, path, dir string,
	max int, timeout time.Duration) int {

	// #nosec G304 G703 -- the runner's own --deliveries-out file
	b, err := os.ReadFile(path)
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	var df appscan.DeliveriesFile
	if err := json.Unmarshal(b, &df); err != nil {
		return die("%s is not a cti-appscan deliveries file: %s", safelog.Line(path), safelog.Line(err.Error()))
	}
	var targets []target
	for _, d := range df.Deliveries {
		if d.Hold == "" && d.AppID != "" {
			targets = append(targets, target{key: d.Key, id: d.AppID, name: d.App})
		}
	}
	// #nosec G301 G703 -- owner-only, the operator's --out-dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	_ = os.Chmod(dir, 0o700) // #nosec G302 G703 -- a directory, owner-only
	found, failed := map[string][]appscan.Finding{}, map[string]string{}
	rem := map[string]appscan.Remedy{}
	if src != nil && len(targets) > 0 {
		logf("plan   : %d report(s) to build for their owners", len(targets))
		stop := ""
		for i, t := range targets {
			switch {
			case stop != "":
				failed[t.key] = stop
				continue
			case i >= max:
				failed[t.key] = fmt.Sprintf("over --max-reports %d", max)
				continue
			}
			cctx, cancel := context.WithTimeout(ctx, timeout)
			fs, err := src.OwnerFindings(cctx, t.id)
			cancel()
			if err != nil {
				failed[t.key] = err.Error()
				logf("warn   : %s: findings not read - %s", safelog.Line(t.name), safelog.Line(err.Error()))
				if errors.Is(err, qualysrl.ErrBudget) || ctx.Err() != nil {
					stop = "not attempted: " + err.Error()
				}
				continue
			}
			found[t.key] = fs
		}
		ids := ownerRemedyIDs(found)
		if len(ids) > 0 {
			r, err := src.Remedies(ctx, ids)
			if err != nil {
				logf("warn   : knowledge base: %s", safelog.Line(err.Error()))
			}
			if err != nil && (errors.Is(err, qualysrl.ErrBudget) || ctx.Err() != nil) {
				// Out of budget or out of time: a report sent now would go
				// without its fixes, and a sent scan is never sent again. So
				// nothing goes today and tomorrow's run tries them all. Any
				// other knowledge-base error costs only the texts it covered;
				// those cards say the security team can supply one.
				for k := range found {
					failed[k] = "knowledge base not reached: " + err.Error()
					delete(found, k)
				}
			}
			for k, v := range r {
				rem[k] = v
			}
		}
	}
	generated := time.Now()
	// The SSL Labs grades the weekly run keeps: each email shows its
	// website's. Nil when grading is off.
	tls, warn := appscan.TLSForReport()
	if warn != "" {
		logf("warn   : %s", safelog.Line(warn))
	}

	var send, held, heldText, caveatText strings.Builder
	for _, d := range df.Deliveries {
		d.TLS = tls
		name := safelog.Line(d.App)
		if d.Hold != "" {
			if !d.Retry {
				fmt.Fprintf(&held, "%s\t%s\theld: %s\n", d.Key, tsvField(d.ScanRef), tsvField(d.Hold))
			}
			fmt.Fprintf(&heldText, "%s: %s\n", name, safelog.Line(d.Hold))
			continue
		}
		attached, why := "", "this was a dry run"
		var body []byte
		if src != nil {
			fs, ok := found[d.Key]
			if !ok {
				logf("warn   : %s: no report, not sent today - %s", name, safelog.Line(orText(failed[d.Key], "not fetched")))
				continue
			}
			if d.NoNotice {
				// No notice, so no counts in the plan: take them from the
				// findings the report is built from, which are the same
				// numbers the attachment's summary shows.
				d.Open, d.OpenFromAPI = appscan.OpenVulnCounts(fs), true
			}
			rbody := appscan.RenderOwnerReport(appscan.OwnerReportInput{
				Delivery: d, Findings: fs, Remedies: rem, Org: emailkit.Org(), Generated: generated})
			rname := "report.html"
			if len(rbody) > appscan.MaxMailAttachment {
				why = fmt.Sprintf("it is %.1f MB, over the %d MB email limit", float64(len(rbody))/1e6,
					appscan.MaxMailAttachment/1_000_000)
				logf("warn   : %s: report too large to attach (%d bytes); the email says so", name, len(rbody))
			} else {
				attached, body = reportFileName(d, rname), rbody
			}
		}
		sub := filepath.Join(dir, d.Label())
		if err := os.MkdirAll(sub, 0o700); err != nil { // #nosec G301 G703 -- owner-only, our own name
			logf("warn   : %s: %s", name, safelog.Line(err.Error()))
			continue
		}
		mail := appscan.RenderOwnerMail(d, attached, why)
		werr := appscan.WriteOwnerFile(sub, "mail.html", []byte(mail.HTML))
		if werr == nil {
			werr = appscan.WriteOwnerFile(sub, "subject.txt", []byte(safelog.Line(mail.Subject)+"\n"))
		}
		if werr == nil {
			werr = appscan.WriteOwnerFile(sub, "app.txt", []byte(safelog.Line(d.App)+"\n"))
		}
		if werr == nil && attached != "" {
			werr = appscan.WriteOwnerFile(sub, attached, body)
		}
		if werr != nil {
			logf("warn   : %s: %s", name, safelog.Line(werr.Error()))
			continue
		}
		att := ""
		if attached != "" {
			att = filepath.Join(sub, attached)
		}
		// key, ref, web app id, the application's directory, the attachment
		fmt.Fprintf(&send, "%s\t%s\t%s\t%s\t%s\n", d.Key, tsvField(d.ScanRef), tsvField(d.AppID), sub, att)
		if c := strings.TrimSpace(d.Caveat); c != "" {
			// Not held: the email carries the caveat, and the operator is told.
			fmt.Fprintf(&caveatText, "%s: %s\n", name, safelog.Line(c))
			logf("caveat : %s: the email says the scan may be incomplete - %s", name, safelog.Line(c))
		}
	}
	for _, w := range []struct{ name, body string }{
		{"send.tsv", send.String()}, {"held.tsv", held.String()}, {"held.txt", heldText.String()},
		{"caveat.txt", caveatText.String()},
	} {
		if err := appscan.WriteOwnerFile(dir, w.name, []byte(w.body)); err != nil {
			return die("writing %s: %s", w.name, safelog.Line(err.Error()))
		}
	}
	logf("owners : %d email(s) ready, %d held", strings.Count(send.String(), "\n"),
		strings.Count(heldText.String(), "\n"))
	return exitOK
}

// tsvField keeps a value on one TSV field.
func tsvField(s string) string {
	// Every control character, not just the three that break a TSV line: the
	// delivered log refuses control characters in a ref or a status, and a held
	// scan that is refused is re-reported on every run. Hold text embeds the
	// scanner's own status strings.
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

var slugRE = regexp.MustCompile(`[^a-z0-9]+`)

// reportFileName is what the recipient sees: the application and the date.
func reportFileName(d appscan.Delivery, redacted string) string {
	slug := strings.Trim(slugRE.ReplaceAllString(strings.ToLower(d.App), "-"), "-")
	if len(slug) > 48 {
		slug = strings.Trim(slug[:48], "-")
	}
	if slug == "" {
		slug = "web-app"
	}
	ext := filepath.Ext(redacted)
	if ext != ".zip" {
		ext = ".html"
	}
	day := time.Now()
	if !d.Finished.IsZero() {
		day = d.Finished
	}
	return slug + "-scan-report-" + day.Local().Format("2006-01-02") + ext
}

// ownerRemedyIDs is every finding ID the owner reports explain, across all
// applications, for one knowledge-base lookup. Information-gathered items
// are listed by title only, so they need no text.
func ownerRemedyIDs(found map[string][]appscan.Finding) []string {
	seen := map[string]bool{}
	var ids []string
	for _, fs := range found {
		for _, f := range fs {
			if f.Kind == "INFORMATION_GATHERED" || f.ID == "" || seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			ids = append(ids, f.ID)
		}
	}
	sort.Strings(ids)
	return ids
}

func orText(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
