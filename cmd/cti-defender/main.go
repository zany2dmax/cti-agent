// cti-defender reports Microsoft Defender for Cloud attack paths: what is
// exposed to the internet, on which VM, and which vulnerable software makes
// it matter. Read-only against Azure.
//
//	cti-defender --check
//	cti-defender --out r.html --text-out r.txt --subject-out r.subject --state-out r.state.json --health-out h.json
//	cti-defender --commit-state r.state.json     # after the send
//	cti-defender --alerts ...                     # security alerts; see alerts.go
//
// It reads Azure Resource Graph as the app registration cti-agent-defender
// (Reader on the management group): every attack path, the "Update
// <software>" assessments that carry each path's CVEs (joined on
// risk.attackPathsReferences, or the VM for a finding not linked yet), the
// VM's OS, size, power state and tags, and the subscriptions' names. CVEs are
// checked against the CISA KEV catalog cti-enrich keeps.
//
// It compares the paths with its state (state/defender-paths.json) and
// writes a report only when a path is new, reopened, worse or closed: an
// empty --subject-out means there is nothing to send. It sends nothing:
// run-defender hands the files to cti-mailer, then runs --commit-state, so
// a path counts as reported only once the email went out.
//
// Credentials: TENANT_ID (shared with Graph), DEFENDER_CLIENT_ID and
// DEFENDER_CLIENT_SECRET, as systemd credentials. Settings in defender.env:
// DEFENDER_SUBSCRIPTIONS (default: every subscription the app can read) and
// DEFENDER_MIN_RISK (default High).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/azure"
	"github.com/zany2dmax/cti-agent/internal/defender"
	"github.com/zany2dmax/cti-agent/internal/emailkit"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/health"
	"github.com/zany2dmax/cti-agent/internal/kev"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

const (
	exitOK    = 0
	exitErr   = 1
	exitUsage = 2
)

const lane = "defender"

func main() { os.Exit(run()) }

func logf(format string, a ...any) { fmt.Fprintf(os.Stderr, "[defender] "+format+"\n", a...) }

func die(format string, a ...any) int {
	logf("error  : "+format, a...)
	return exitErr
}

type options struct {
	out, textOut, subjectOut string
	statePath, stateOut      string
	healthOut, gapsPath      string
	from                     string
	subs                     []string
	minRisk                  string
	ticketsOut               string
	ticketSlot               bool
	alertsState              string
}

func run() int {
	check := flag.Bool("check", false,
		"read-only: sign in as the app, count the subscriptions it can read, the attack paths, and the "+
			"subscriptions without Defender CSPM (where no path can show); print counts and exit")
	out := flag.String("out", "", "write the HTML report here")
	textOut := flag.String("text-out", "", "write the plain-text report here")
	subjectOut := flag.String("subject-out", "",
		"write the subject line here; the file is empty when nothing is new, worse or closed (nothing to send)")
	stateFile := flag.String("state", "",
		"the lane's record of the paths it has reported (default $FLEET_HOME/state/defender-paths.json)")
	stateOut := flag.String("state-out", "",
		"write the state this report leads to here, for --commit-state after the send")
	commitState := flag.String("commit-state", "",
		"replace the state with this --state-out file (validated), after the send; then exit")
	healthOut := flag.String("health-out", "",
		"write the lane health report here: subscriptions without Defender CSPM, paths whose VM was not found, a KEV catalog that could not be read")
	gaps := flag.String("expected-gaps", health.DefaultDeclarations(),
		"the organization's declared gaps (the org pack's expected-gaps.txt, installed)")
	from := flag.String("from", "",
		"read saved Resource Graph results from this folder (paths.json, assessments.json, vms.json, containers.json, pricings.json; "+
			"az graph query output or a JSON array) instead of Azure, for testing")
	minRisk := flag.String("min-risk", "",
		"report paths at this risk or above: Low, Medium, High or Critical (default DEFENDER_MIN_RISK, else High)")
	ticketsOut := flag.String("tickets-out", "",
		"also write the open and closed paths for cti-jira --defender-paths here (one ticket per path)")
	ticketSlot := flag.Bool("ticket-slot", false,
		"leave a Ticket slot on every path in the report, for --stamp-tickets to fill once cti-jira has run")
	stampTickets := flag.String("stamp-tickets", "",
		"fill the Ticket slots of the --out and --text-out reports from this cti-jira --ref-out file, then exit; "+
			"a missing or unreadable file stamps each slot \"status unavailable\"")
	alerts := flag.Bool("alerts", false,
		"security alerts instead of attack paths (its own 15-minute timer): new, reopened and closed alerts at "+
			"DEFENDER_ALERT_MIN_SEVERITY or above; the state defaults to $FLEET_HOME/state/defender-alerts.json, and "+
			"--commit-state, --stamp-tickets and --tickets-out work on alerts")
	pathsState := flag.String("paths-state", "",
		"with --alerts: the path state to read (never written), to say whether an alert's VM is on an attack path "+
			"(default $FLEET_HOME/state/defender-paths.json)")
	alertsState := flag.String("alerts-state", "",
		"without --alerts: the alert state the path run reads for its health report (alerts_stale, alerts_unreadable; "+
			"default $FLEET_HOME/state/defender-alerts.json)")
	flag.Parse()
	if flag.NArg() > 0 {
		logf("error  : unexpected argument %q", safelog.LineMax(flag.Arg(0), 60))
		return exitUsage
	}

	if *stampTickets != "" {
		if *alerts {
			return doStampAlerts(*stampTickets, *out, *textOut)
		}
		return doStamp(*stampTickets, *out, *textOut)
	}
	fleetenv.Load()
	o := options{
		out: *out, textOut: *textOut, subjectOut: *subjectOut,
		statePath: *stateFile, stateOut: *stateOut, healthOut: *healthOut, gapsPath: *gaps, from: *from,
		ticketsOut: *ticketsOut, ticketSlot: *ticketSlot, alertsState: *alertsState,
	}
	home := strings.TrimSpace(os.Getenv("FLEET_HOME"))
	if o.statePath == "" {
		if home == "" {
			return die("FLEET_HOME is not set, so the state file cannot be found (or pass --state)")
		}
		name := "defender-paths.json"
		if *alerts {
			name = "defender-alerts.json"
		}
		o.statePath = filepath.Join(home, "state", name)
	}
	if *commitState != "" {
		if *alerts {
			return doCommitAlerts(*commitState, o.statePath)
		}
		return doCommit(*commitState, o.statePath)
	}
	if o.alertsState == "" && home != "" {
		o.alertsState = filepath.Join(home, "state", "defender-alerts.json")
	}
	subs, err := subscriptions(os.Getenv("DEFENDER_SUBSCRIPTIONS"))
	if err != nil {
		return die("%s", err)
	}
	o.subs = subs
	o.minRisk = firstNonEmpty(*minRisk, os.Getenv("DEFENDER_MIN_RISK"), "High")
	if defender.RiskRank(o.minRisk) == 0 {
		return die("min risk %q is not Low, Medium, High or Critical", safelog.LineMax(o.minRisk, 30))
	}

	src, err := source(o.from)
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if *check {
		if rc := doCheck(ctx, src, o.subs); rc != exitOK {
			return rc
		}
		return checkAlerts(ctx, src, o.subs)
	}
	if *alerts {
		if o.out == "" || o.textOut == "" || o.subjectOut == "" || o.stateOut == "" {
			logf("error  : --alerts needs --out, --text-out, --subject-out and --state-out (or --commit-state, or --stamp-tickets)")
			return exitUsage
		}
		if o.healthOut != "" {
			logf("error  : --health-out is the path run's: the lane's one health report reads the alert state")
			return exitUsage
		}
		minSev, days, err := alertSettings()
		if err != nil {
			return die("%s", err)
		}
		ao := alertOptions{options: o, pathsState: *pathsState, minSev: minSev, lookback: days}
		if ao.pathsState == "" && home != "" {
			ao.pathsState = filepath.Join(home, "state", "defender-paths.json")
		}
		return doAlerts(ctx, src, ao)
	}
	if o.out == "" || o.textOut == "" || o.subjectOut == "" || o.stateOut == "" {
		logf("error  : --out, --text-out, --subject-out and --state-out are all required (or --check, or --commit-state)")
		return exitUsage
	}
	return doReport(ctx, src, o)
}

// subscriptions parses DEFENDER_SUBSCRIPTIONS: subscription IDs separated by
// commas or spaces. Empty means every subscription the app can read.
func subscriptions(raw string) ([]string, error) {
	var out []string
	for _, s := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		s = strings.ToLower(strings.TrimSpace(s))
		if !azure.IsGUID(s) {
			return nil, fmt.Errorf("DEFENDER_SUBSCRIPTIONS: %q is not a subscription ID", safelog.LineMax(s, 60))
		}
		out = append(out, s)
	}
	return out, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// querier is Azure, or a folder of saved results.
type querier interface {
	query(ctx context.Context, name, q string, subs []string, page int) ([]json.RawMessage, error)
}

type live struct{ c *azure.Client }

func (l live) query(ctx context.Context, _ string, q string, subs []string, page int) ([]json.RawMessage, error) {
	return l.c.Query(ctx, q, subs, page)
}

type saved struct{ dir string }

func (s saved) query(_ context.Context, name, _ string, _ []string, _ int) ([]json.RawMessage, error) {
	path := filepath.Join(s.dir, name+".json")
	// #nosec G304 -- a folder the operator named with --from, for testing.
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rows []json.RawMessage
	if json.Unmarshal(b, &rows) == nil {
		return rows, nil
	}
	var wrapped struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &wrapped); err != nil {
		return nil, fmt.Errorf("%s: not a JSON array or az graph query output", filepath.Base(path))
	}
	return wrapped.Data, nil
}

func source(from string) (querier, error) {
	if from != "" {
		return saved{dir: from}, nil
	}
	tenant := fleetenv.Secret("TENANT_ID")
	id := fleetenv.Secret("DEFENDER_CLIENT_ID")
	secret := fleetenv.Secret("DEFENDER_CLIENT_SECRET")
	if strings.TrimSpace(id) == "" || secret == "" || strings.TrimSpace(tenant) == "" {
		return nil, errors.New("TENANT_ID, DEFENDER_CLIENT_ID and DEFENDER_CLIENT_SECRET must all be stored " +
			"(sudo cti-agent-secrets set NAME); the app is cti-agent-defender")
	}
	c, err := azure.New(tenant, id, secret)
	if err != nil {
		return nil, err
	}
	return live{c: c}, nil
}

// data is everything one run read.
type data struct {
	paths      []defender.Path
	software   []defender.Software
	edrs       []defender.EDR
	vms        []defender.VM
	containers []defender.Container
	pricings   []defender.Pricing
	problems   []string
}

func read(ctx context.Context, src querier, subs []string) (data, error) {
	var d data
	rows, err := src.query(ctx, "paths", defender.PathsQuery, subs, 200)
	if err != nil {
		return d, fmt.Errorf("attack paths: %w", err)
	}
	d.paths, d.problems = defender.ParsePaths(rows)
	if rows, err = src.query(ctx, "containers", defender.ContainersQuery, subs, 1000); err != nil {
		return d, fmt.Errorf("subscriptions and resource groups: %w", err)
	}
	d.containers = defender.ParseContainers(rows)
	if rows, err = src.query(ctx, "pricings", defender.PricingsQuery, subs, 1000); err != nil {
		return d, fmt.Errorf("defender plans: %w", err)
	}
	d.pricings = defender.ParsePricings(rows)
	ids := defender.VMIDs(d.paths)
	if len(ids) == 0 {
		return d, nil
	}
	qs, err := defender.AssessmentsQueries(ids)
	if err != nil {
		return d, err
	}
	for _, q := range qs {
		rows, err := src.query(ctx, "assessments", q, subs, 50)
		if err != nil {
			return d, fmt.Errorf("assessments: %w", err)
		}
		sw, edrs, problems := defender.ParseAssessments(rows)
		d.software = append(d.software, sw...)
		d.edrs = append(d.edrs, edrs...)
		d.problems = append(d.problems, problems...)
	}
	if qs, err = defender.VMsQueries(ids); err != nil {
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

// readable is the subscriptions the run covered, by ID, with their names.
func readable(d data, subs []string) map[string]string {
	out := map[string]string{}
	want := map[string]bool{}
	for _, s := range subs {
		want[s] = true
	}
	for _, c := range d.containers {
		if c.Kind == "subscription" && (len(want) == 0 || want[c.Subscription]) {
			out[c.Subscription] = c.Name
		}
	}
	return out
}

// blind is the readable subscriptions without Defender CSPM on Standard.
func blind(d data, subs map[string]string) []string {
	std := map[string]bool{}
	for _, p := range d.pricings {
		if strings.EqualFold(p.Tier, "Standard") {
			std[p.Subscription] = true
		}
	}
	var out []string
	for id := range subs {
		if !std[id] {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func doCheck(ctx context.Context, src querier, subs []string) int {
	d, err := read(ctx, src, subs)
	if err != nil {
		fmt.Printf("FAIL: %s\n", safelog.Line(err.Error()))
		return exitErr
	}
	all := readable(d, subs)
	if len(all) == 0 {
		fmt.Println("FAIL: signed in, but the app can read no subscription (is Reader on the management group still assigned?)")
		return exitErr
	}
	for _, want := range subs {
		if _, ok := all[want]; !ok {
			fmt.Printf("FAIL: DEFENDER_SUBSCRIPTIONS names %s, which the app cannot read\n", want)
			return exitErr
		}
	}
	b := blind(d, all)
	fmt.Printf("OK: %d subscriptions readable, %d attack paths, %d VMs on them; %d subscriptions without Defender CSPM\n",
		len(all), len(d.paths), len(defender.VMIDs(d.paths)), len(b))
	for _, id := range b {
		fmt.Printf("  no CSPM (no attack path can show): %s %s\n", safelog.LineMax(all[id], 60), id)
	}
	return exitOK
}

func doReport(ctx context.Context, src querier, o options) int {
	now := time.Now()
	decls, err := health.LoadDeclarations(o.gapsPath)
	if err != nil {
		return die("--expected-gaps: %s", safelog.Line(err.Error()))
	}
	d, err := read(ctx, src, o.subs)
	if err != nil {
		writeHealthError(o.healthOut, now, err)
		return die("could not read Defender for Cloud: %s", safelog.Line(err.Error()))
	}
	subs := readable(d, o.subs)
	if len(subs) == 0 {
		err := errors.New("signed in, but the app can read no subscription")
		writeHealthError(o.healthOut, now, err)
		return die("%s (is Reader on the management group still assigned?)", err)
	}
	// A subscription named in DEFENDER_SUBSCRIPTIONS that the app cannot
	// read makes the run incomplete: a path there must not read as closed.
	complete := true
	for _, want := range o.subs {
		if _, ok := subs[want]; !ok {
			complete = false
			logf("warn   : DEFENDER_SUBSCRIPTIONS names %s, which the app cannot read", want)
		}
	}
	for _, p := range d.problems {
		logf("warn   : %s", safelog.Line(p))
	}
	if len(d.problems) > 0 {
		// A path row that did not parse could be an open path: do not close it.
		complete = false
	}

	home := strings.TrimSpace(os.Getenv("FLEET_HOME"))
	kevSet, kerr := kev.LoadCatalog(home)
	if kerr != nil {
		logf("warn   : KEV catalog unreadable, so no CVE is marked as on KEV: %s", safelog.Line(kerr.Error()))
		kevSet = nil
	}
	findings := defender.Build(defender.Inputs{
		Paths: d.paths, Software: d.software, EDRs: d.edrs, VMs: d.vms, Containers: d.containers, KEV: kevSet,
	})

	prev, err := defender.LoadState(o.statePath, now)
	if err != nil {
		return die("state %s: %s (fix or move it aside; starting fresh would re-mail every open path)",
			safelog.Line(o.statePath), safelog.Line(err.Error()))
	}
	changes, next := defender.Diff(prev, findings, o.minRisk, complete, now)
	defender.MarkEmailed(next, changes, now)
	b := blind(d, subs)
	rep := defender.Report{Changes: changes, KEVUnavailable: kerr != nil, Blind: len(b), Generated: now, TicketSlot: o.ticketSlot}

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
		tf := defender.Tickets(findings, changes, o.minRisk, kerr != nil, now)
		if err := defender.WriteTickets(o.ticketsOut, tf); err != nil {
			return die("--tickets-out: %s", safelog.Line(err.Error()))
		}
	}
	if err := defender.SaveState(o.stateOut, next, now); err != nil {
		return die("--state-out: %s", safelog.Line(err.Error()))
	}
	if o.healthOut != "" {
		hr := healthReport(d, subs, b, findings, kerr, now)
		alertHealth(&hr, o.alertsState, now)
		hr.Apply(decls, now)
		if err := health.Write(o.healthOut, hr); err != nil {
			return die("--health-out: %s", safelog.Line(err.Error()))
		}
	}
	counts := map[defender.ChangeKind]int{}
	for _, c := range changes {
		counts[c.Kind]++
	}
	// Counts only: the journal never names a VM.
	logf("done   : %d subscriptions, %d attack paths (%d at %s or above); new %d, reopened %d, worse %d, closed %d; %d without CSPM",
		len(subs), len(d.paths), atOrAbove(findings, o.minRisk), o.minRisk,
		counts[defender.New], counts[defender.Reopened], counts[defender.Worse], counts[defender.Closed], len(b))
	return exitOK
}

func subjectLine(s string) string {
	if s == "" {
		return ""
	}
	return s + "\n"
}

func atOrAbove(fs []defender.Finding, min string) int {
	n := 0
	for _, f := range fs {
		if defender.RiskRank(f.Path.Risk) >= defender.RiskRank(min) {
			n++
		}
	}
	return n
}

// healthReport is the lane's coverage: every readable subscription should
// have Defender CSPM, every path's VM should resolve, and KEV should be read.
func healthReport(d data, subs map[string]string, blind []string, fs []defender.Finding, kerr error, now time.Time) health.Report {
	r := health.New(lane, now)
	r.WindowHours = 0
	r.Of = len(subs)
	for _, id := range blind {
		r.Add(subs[id], id, "no_cspm", "Defender CSPM is not on Standard, so no attack path can show here")
	}
	r.Covered = r.Of - len(blind)
	for _, f := range fs {
		if f.VM == nil {
			r.Add(f.HostName(), f.Path.ID, "vm_unresolved", "the path's VM was not found in Resource Graph")
		}
	}
	if kerr != nil {
		r.Add("CISA KEV catalog", "", "kev_unavailable", "no CVE could be checked against KEV this run")
	}
	for _, p := range d.problems {
		r.Add("Resource Graph", "", "unreadable_row", p)
	}
	return r
}

func writeHealthError(path string, now time.Time, err error) {
	if path == "" {
		return
	}
	r := health.New(lane, now)
	r.Error = health.Clean(err.Error(), 300)
	if werr := health.Write(path, r); werr != nil {
		logf("warn   : --health-out: %s", safelog.Line(werr.Error()))
	}
}

func doCommit(from, to string) int {
	now := time.Now()
	s, err := defender.LoadState(from, now)
	if err != nil {
		return die("--commit-state %s: %s", safelog.Line(from), safelog.Line(err.Error()))
	}
	if _, err := os.Stat(from); err != nil {
		return die("--commit-state %s: %s", safelog.Line(from), safelog.Line(err.Error()))
	}
	if err := defender.SaveState(to, s, now); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	logf("state  : %d paths recorded", len(s.Paths))
	return exitOK
}

// doStamp fills the Ticket slots of a report already written. The refs file
// is cti-jira's; when it is missing or damaged every slot says so, rather
// than the report claiming nothing about the ticket.
func doStamp(refsPath, htmlPath, textPath string) int {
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
	refs, rerr := defender.ReadRefs(refsPath)
	why := ""
	if rerr != nil {
		refs, why = nil, "the Jira step did not report"
		logf("warn   : ticket refs %s: %s", safelog.Line(refsPath), safelog.Line(rerr.Error()))
	}
	h, t := defender.Stamp(string(htmlBody), string(text), refs, why)
	for _, w := range []struct{ path, body string }{{htmlPath, h}, {textPath, t}} {
		if err := os.WriteFile(w.path, []byte(w.body), 0o600); err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
	}
	return exitOK
}
