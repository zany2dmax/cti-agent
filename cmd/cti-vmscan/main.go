// cti-vmscan combines the week's Qualys VM scan-result notices into one notice that
// the scheduled scans ran and what they covered (no severity counts, on purpose).
//
//	cti-vmscan --out w.html --text-out w.txt --subject-out w.subject --seen-out w.seen.json
//	cti-vmscan --commit-seen w.seen.json     # after the send: let cleanup archive them
//
// It reads the notices that arrived in the CTI mailbox over the last week
// (Graph, read-only), takes the newest result of every scheduled scan Qualys
// lists, expects every active Qualys scan schedule due in the window (plus
// any title in --scans or VMSCAN_SCANS), and renders ONE report with the
// scans kept separate. A scan named there with no result, or a week with no
// scan at all, is the first thing the report says. A scan launched by hand is
// listed, not counted. It sends nothing: run-vmscan hands the files to
// cti-mailer.
//
// # WHAT "USED" MEANS FOR THE MAILBOX CLEANUP
//
// --seen-out lists the results notices of the scans this report covered. run-vmscan commits that file only after a real send, so "the lane
// has used it" means the report reached its audience, and the mailbox cleanup
// archives those notices 48 hours later. Of the other Qualys notices for the
// same scan, "Scan Completed" and the task-owner "Completed Vulnerability Scan
// Notification" carry nothing the report uses: for a run that FINISHED they
// are claimed too, marked for the cleanup to delete rather than archive, and
// only when each matches the run (vmscan.Companion.Matches). An unfinished
// run's companions stay in the inbox with it.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/appscan/qualys"
	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/graph"
	"github.com/zany2dmax/cti-agent/internal/layout"
	"github.com/zany2dmax/cti-agent/internal/mailbox"
	"github.com/zany2dmax/cti-agent/internal/netmap"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/vmscan"
	"github.com/zany2dmax/cti-agent/internal/xlsx"
)

const (
	exitOK    = 0
	exitErr   = 1
	exitUsage = 2
)

func main() { os.Exit(run()) }

func logf(format string, a ...any) { fmt.Fprintf(os.Stderr, "[vmscan] "+format+"\n", a...) }

func die(format string, a ...any) int {
	logf("error  : "+format, a...)
	return exitErr
}

func run() int {
	since := flag.Duration("since", 7*24*time.Hour, "how far back to look for scan-result notices")
	scansFlag := flag.String("scans", "",
		"comma-separated extra scan titles to expect each week, on top of Qualys's active scan "+
			"schedules (default VMSCAN_SCANS); one that launched no scan is reported as missing. "+
			"Every scheduled scan that ran is included either way")
	out := flag.String("out", "", "write the HTML here")
	textOut := flag.String("text-out", "", "write the plain-text version here")
	subjectOut := flag.String("subject-out", "", "write the subject line here")
	seenOut := flag.String("seen-out", "",
		"write the notices this report covered here, for --commit-seen after the send")
	noCoverage := flag.Bool("no-coverage", false,
		"skip the check of the network spreadsheet against the Asset Groups the scans cover")
	subnetsFile := flag.String("subnets-file", "",
		"read the network spreadsheet (.xlsx) from this file instead of SharePoint, for testing")
	csvOut := flag.String("csv-out", "",
		"write the coverage findings as a worksheet (CSV) here, for the runner to attach: "+
			"one row per network not scanned or spreadsheet row to fix, with its sheet row and a blank column for the teams to say why")
	fixesOut := flag.String("fixes-out", "",
		"write the spreadsheet rows the network team has to correct as JSON here, for "+
			"cti-jira --vmscan-fixes to file as one help-desk ticket")
	commitSeen := flag.String("commit-seen", "",
		"record a --seen-out file in the processed log the mailbox cleanup reads; then exit")
	check := flag.Bool("check", false,
		"read-only: check the Graph credentials, the network spreadsheet, the Qualys Asset Group list, "+
			"scan list and scan schedules the report needs, print counts, and exit")
	ticketSlot := flag.Bool("ticket-slot", false,
		"leave a slot after the network team's sections for --stamp-ticket to fill with the spreadsheet ticket")
	stampTicket := flag.String("stamp-ticket", "",
		"fill the ticket slot in the --out and --text-out reports already written, from this "+
			"cti-jira --vmscan-fixes --ref-out file (missing or unreadable: the line says the status is unavailable); then exit")
	slaProbe := flag.Bool("sla-probe", false,
		"read-only: count every confirmed open detection by severity and age since first found, "+
			"with and without Qualys's superseded-QID filter, and show which KnowledgeBase fields could "+
			"group QIDs one patch fixes; prints counts, QIDs and titles, never a host; then exit")
	slaSeverities := flag.String("sla-severities", "3,4,5",
		"with --sla-probe: the severities to read, comma-separated, 1-5")
	slaKB := flag.Int("sla-kb", 25,
		"with --sla-probe: how many of the most widespread QIDs to look up in the KnowledgeBase (0 skips it)")
	slaExplain := flag.Bool("sla-explain", false,
		"read-only: judge every confirmed open detection against the SLA settings in vmscan.env, group the "+
			"overdue ones into fixes (one patch, one group) and list every group, the ones a ticket would be "+
			"filed for first; prints QIDs, titles and host counts, never a host; then exit")
	flag.Parse()

	if *commitSeen != "" {
		return doCommitSeen(*commitSeen)
	}
	if *stampTicket != "" {
		return doStampTicket(*stampTicket, *out, *textOut)
	}

	fleetenv.Load()
	cfg, err := config.LoadGraphOnly()
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	if err := qualys.UsePlatform(cfg.QualysBaseURL, os.Getenv("QUALYS_PORTAL_HOSTS")); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	// The network sheet's conventions that are one IP plan's habits, not the
	// format's: which octet marks a user network, and extra row labels.
	if err := netmap.UseSheetConventions(os.Getenv("VMSCAN_USER_OCTET"), os.Getenv("VMSCAN_EXTRA_LABELS")); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	if *check {
		return doCheck(cfg, *scansFlag)
	}
	if *slaProbe {
		return doSLAProbe(cfg, *slaSeverities, *slaKB)
	}
	if *slaExplain {
		return doSLAExplain(cfg)
	}
	expected := expectedScans(*scansFlag)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	g := graph.New(cfg.TenantID, cfg.ClientID, cfg.ClientSecret)
	// HTML: the report link is in an <a href> that Graph's text conversion drops.
	msgs, err := g.RecentMessagesHTML(ctx, cfg.GraphMailbox, cfg.GraphFolder, time.Now().Add(-*since))
	if err != nil {
		return die("reading the mailbox: %s", safelog.Line(err.Error()))
	}

	scans, seen, problems := collect(msgs, expected)
	for _, p := range problems {
		logf("warn   : %s", safelog.Line(p))
	}
	// Which scans ran comes from Qualys; the notices add their detail. Without
	// the list, the notices alone, and the report says so.
	// Which scans SHOULD have run comes from Qualys's schedules; --scans and
	// VMSCAN_SCANS only add to it.
	listErr, schedErr := "", ""
	var schedules []vmscan.Schedule
	now := time.Now()
	switch {
	case cfg.QualysBaseURL == "" || cfg.QualysUsername == "":
		listErr = "QUALYS_BASE_URL and QUALYS_USERNAME are not set"
		schedErr = listErr
	default:
		list, err := fetchScans(ctx, cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword, now.Add(-*since))
		if err != nil {
			listErr = safelog.Line(err.Error())
		} else {
			logf("list   : Qualys lists %d scan(s) launched in the last %s", len(list), *since)
			scans = vmscan.WithNotices(list, scans)
		}
		if schedules, err = fetchSchedules(ctx, cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword); err != nil {
			schedErr = safelog.Line(err.Error())
		}
	}
	if listErr != "" {
		logf("warn   : Qualys scan list not read, using the notices alone: %s", listErr)
	}
	notJudged := 0
	if schedErr == "" {
		var due []string
		due, notJudged = vmscan.DueTitles(schedules, now.Add(-*since), now)
		logf("sched  : %d scan schedule(s) in Qualys, %d due this week, %d switched off, %d not judged",
			len(schedules), len(due), len(vmscan.Inactive(schedules)), notJudged)
		expected = mergeTitles(due, expected)
	} else {
		logf("warn   : Qualys scan schedules not read, so a schedule that launched nothing is not detected: %s", schedErr)
	}
	week := vmscan.Combine(scans, expected)
	week.ListUnavailable = listErr
	week.FromSchedules = schedErr == ""
	week.SchedulesUnavailable = schedErr
	week.Inactive = vmscan.Inactive(schedules)
	week.NotJudged = notJudged
	for _, s := range week.Scans {
		if s.NoNotice {
			logf("warn   : %q ran (Qualys lists it) but its results notice did not arrive", safelog.Line(s.Title))
		}
	}
	if !*noCoverage {
		week.Coverage = coverage(ctx, cfg, g, week, *subnetsFile)
		week.Coverage.TicketSlot = *ticketSlot
		week.Coverage.GapTeams = os.Getenv("VMSCAN_GAP_TEAMS")
		if c := week.Coverage; c.Unavailable != "" {
			logf("warn   : coverage check not run: %s", safelog.Line(c.Unavailable))
		} else {
			logf("cover  : %d corp network(s) checked, %d covered, %d gap(s), %d to look at, %d need a decision",
				c.Checked, c.Covered, len(c.Gaps()), len(c.Oddities()), len(c.Questions))
		}
	}
	for _, m := range week.Missing {
		logf("warn   : no result for %q in the last %s", safelog.Line(m), *since)
	}
	logf("scans  : %d scheduled scan(s) reported, %d missing, %d launched by hand",
		len(week.Scans), len(week.Missing), len(week.Other))

	org := strings.TrimSpace(os.Getenv("FLEET_ORG"))
	if org == "" {
		org = "Security"
	}
	block := vmscan.Render(week, org, time.Now())

	for path, content := range map[string]string{*out: block.HTML, *textOut: block.Text, *subjectOut: block.Subject + "\n"} {
		if path == "" {
			continue
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return die("writing %s: %s", safelog.Line(path), safelog.Line(err.Error()))
		}
		logf("wrote  : %s", safelog.Line(path))
	}
	fmt.Println(block.Subject)

	if *csvOut != "" && week.Coverage != nil {
		c := week.Coverage
		// Nothing to work through, nothing to attach.
		if len(c.Gaps())+len(c.Questions)+len(c.Oddities()) > 0 {
			if err := os.WriteFile(*csvOut, []byte(c.CSV()), 0o600); err != nil {
				logf("warn   : could not write %s: %s", safelog.Line(*csvOut), safelog.Line(err.Error()))
			}
		}
	}
	if *fixesOut != "" && week.Coverage != nil {
		f := week.Coverage.Fixes(time.Now())
		if err := os.WriteFile(*fixesOut, f.JSON(), 0o600); err != nil {
			logf("warn   : could not write %s: %s - no spreadsheet ticket this week",
				safelog.Line(*fixesOut), safelog.Line(err.Error()))
		} else if f.Held {
			logf("fixes  : held (%s) - the spreadsheet ticket is left alone", safelog.Line(f.HeldWhy))
		} else {
			logf("fixes  : %d spreadsheet row(s) to correct, %d to clean up, for the network team (list %s)",
				len(f.Fixes), len(f.Cleanup), f.Hash)
		}
	}
	if *seenOut != "" {
		if err := writeSeen(*seenOut, seen); err != nil {
			logf("warn   : could not write %s: %s - these notices will not be archived this week",
				safelog.Line(*seenOut), safelog.Line(err.Error()))
		}
	}
	return exitOK
}

// Seams so --check can be tested without Graph or Qualys.
var (
	graphToken = func(ctx context.Context, g *graph.Client) error {
		_, err := g.AccessToken(ctx)
		return err
	}
	driveContent = func(ctx context.Context, g *graph.Client, drive, item string) ([]byte, error) {
		return g.DriveItemContent(ctx, drive, item, 32<<20)
	}
	fetchGroups    = netmap.FetchGroups
	fetchScans     = vmscan.FetchScans
	fetchSchedules = vmscan.FetchSchedules
	fetchDets      = vmscan.FetchDetections
	fetchKB        = vmscan.FetchKB
)

// doCheck answers "would the weekly get its inputs?" without reading the
// mailbox: a Graph token, the network spreadsheet the coverage check reads
// (located, readable, its sheet present), and one Qualys Asset Group list.
// It writes nothing and prints counts only - no network, group or scan names -
// because the heartbeat runs it, and what a beat reads is sent with its
// context. The coverage check is what holds this lane's timer off, so a
// coverage input that is missing is a failure here, not a note.
func doCheck(cfg config.Config, scansFlag string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	failed := 0
	// The scans expected come from Qualys's schedules (counted below); this
	// line only says what --scans or VMSCAN_SCANS adds on top.
	if n := len(expectedScans(scansFlag)); n > 0 {
		logf("check  : VMSCAN_SCANS adds %d title(s) to the scan schedules (rarely needed)", n)
	} else {
		logf("check  : scans expected from the Qualys scan schedules alone")
	}

	g := graph.New(cfg.TenantID, cfg.ClientID, cfg.ClientSecret)
	if err := graphToken(ctx, g); err != nil {
		logf("FAIL   : Graph token: %s", safelog.Line(err.Error()))
		failed++
	} else {
		logf("OK     : Graph token (mailbox roles: cti-mailer --check)")
	}

	drive, item := strings.TrimSpace(os.Getenv("SUBNETS_DRIVE_ID")), strings.TrimSpace(os.Getenv("SUBNETS_ITEM_ID"))
	sheetName := strings.TrimSpace(os.Getenv("SUBNETS_SHEET"))
	if sheetName == "" {
		sheetName = "Sites"
	}
	switch {
	case drive == "" || item == "":
		logf("FAIL   : SUBNETS_DRIVE_ID and SUBNETS_ITEM_ID are not set, so the network spreadsheet is not located")
		failed++
	case failed > 0:
		logf("skip   : network spreadsheet not read without a Graph token")
	default:
		data, err := driveContent(ctx, g, drive, item)
		if err != nil {
			logf("FAIL   : network spreadsheet cannot be read: %s", safelog.Line(err.Error()))
			failed++
			break
		}
		rows, err := xlsx.ReadSheetRows(data, sheetName)
		if err != nil {
			logf("FAIL   : network spreadsheet cannot be parsed: %s", safelog.Line(err.Error()))
			failed++
			break
		}
		subs := netmap.ParseSiteRows(rows)
		locs := map[string]bool{}
		for _, s := range subs {
			locs[s.Location] = true
		}
		logf("OK     : network spreadsheet, sheet %q, %d row(s), %d network row(s) under %d location(s)",
			safelog.Line(sheetName), len(rows), len(subs), len(locs))
	}

	if cfg.QualysBaseURL == "" || cfg.QualysUsername == "" || cfg.QualysPassword == "" {
		logf("FAIL   : QUALYS_BASE_URL, QUALYS_USERNAME and QUALYS_PASSWORD are not all set")
		failed++
	} else if groups, err := fetchGroups(ctx, cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword); err != nil {
		logf("FAIL   : Qualys Asset Groups: %s", safelog.Line(err.Error()))
		failed++
	} else {
		logf("OK     : Qualys credentials work, %d Asset Group(s)", len(groups))
		if list, err := fetchScans(ctx, cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword,
			time.Now().Add(-7*24*time.Hour)); err != nil {
			logf("FAIL   : Qualys scan list: %s", safelog.Line(err.Error()))
			failed++
		} else {
			sched, grouped := 0, 0
			for _, sc := range list {
				if sc.Scheduled() {
					sched++
				}
				if len(sc.TargetGroups) > 0 {
					grouped++
				}
			}
			logf("OK     : Qualys scan list, %d scan(s) launched in 7 days, %d scheduled, %d with Asset Groups", len(list), sched, grouped)
		}
		now := time.Now()
		if sch, err := fetchSchedules(ctx, cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword); err != nil {
			logf("FAIL   : Qualys scan schedules: %s", safelog.Line(err.Error()))
			failed++
		} else {
			due, notJudged := vmscan.DueTitles(sch, now.Add(-7*24*time.Hour), now)
			logf("OK     : Qualys scan schedules, %d in all, %d due in the last 7 days, %d switched off, %d not judged",
				len(sch), len(due), len(vmscan.Inactive(sch)), notJudged)
		}
	}

	if failed > 0 {
		logf("check  : %d problem(s); the next run would report its coverage check as not run, or fail", failed)
		return exitErr
	}
	logf("check  : OK")
	return exitOK
}

// coverage compares the network spreadsheet with the Asset Groups the scans
// cover. Anything that stops it running becomes Unavailable with the reason, so
// the report says so and the weekly still goes out.
func coverage(ctx context.Context, cfg config.Config, g *graph.Client, week vmscan.Week, file string) *vmscan.Coverage {
	unavailable := func(format string, a ...any) *vmscan.Coverage {
		return &vmscan.Coverage{Unavailable: fmt.Sprintf(format, a...)}
	}
	sheetName := strings.TrimSpace(os.Getenv("SUBNETS_SHEET"))
	if sheetName == "" {
		sheetName = "Sites"
	}

	var data []byte
	var err error
	switch {
	case file != "":
		// #nosec G304 -- an operator-supplied path for a manual test.
		data, err = os.ReadFile(file)
	case strings.TrimSpace(os.Getenv("SUBNETS_DRIVE_ID")) != "" && strings.TrimSpace(os.Getenv("SUBNETS_ITEM_ID")) != "":
		data, err = g.DriveItemContent(ctx, strings.TrimSpace(os.Getenv("SUBNETS_DRIVE_ID")),
			strings.TrimSpace(os.Getenv("SUBNETS_ITEM_ID")), 32<<20)
	default:
		return unavailable("SUBNETS_DRIVE_ID and SUBNETS_ITEM_ID are not set, so the spreadsheet is not located")
	}
	if err != nil {
		return unavailable("the network spreadsheet could not be read: %s", safelog.Line(err.Error()))
	}
	rows, err := xlsx.ReadSheetRows(data, sheetName)
	if err != nil {
		return unavailable("the network spreadsheet could not be parsed: %s", safelog.Line(err.Error()))
	}
	all := netmap.ParseSiteRows(rows)

	rules := netmap.Rules{}
	rulesPath := strings.TrimSpace(os.Getenv("NETRULES_FILE"))
	if rulesPath == "" {
		rulesPath = layout.Conf("netrules.txt")
	}
	// #nosec G304 G703 -- the operator's own rules file, root-owned, named in the settings.
	if b, err := os.ReadFile(rulesPath); err == nil {
		var problems []string
		rules, problems = netmap.ParseRules(string(b))
		for _, p := range problems {
			logf("warn   : %s: %s", safelog.Line(rulesPath), safelog.Line(p))
		}
	}
	corp, questions := netmap.SelectCorp(all, rules)

	// What to tidy in the sheet, and the operator's notes from cross-checks.
	cleanup := netmap.Hygiene(rows, all, questions)
	notesPath := strings.TrimSpace(os.Getenv("NETNOTES_FILE"))
	if notesPath == "" {
		notesPath = layout.Conf("sheet-notes.txt")
	}
	// #nosec G304 G703 -- the operator's own notes file, root-owned, named in the settings.
	if b, err := os.ReadFile(notesPath); err == nil {
		notes, problems := netmap.ParseNotes(string(b))
		for _, p := range problems {
			logf("warn   : %s: %s", safelog.Line(notesPath), safelog.Line(p))
		}
		cleanup = append(netmap.PlaceNotes(notes, all), cleanup...)
	}

	if cfg.QualysBaseURL == "" || cfg.QualysUsername == "" {
		return unavailable("QUALYS_BASE_URL, QUALYS_USERNAME and QUALYS_PASSWORD are not set, so the Asset Groups cannot be listed")
	}
	// With no scan reported there is nothing to compare against: every location
	// would read as unscanned. Say the check could not be judged instead.
	if len(week.Scans) == 0 {
		return unavailable("no scheduled scan's results notice arrived in the window, so there are no " +
			"Target Groups to compare the spreadsheet with")
	}
	groups, err := netmap.FetchGroups(ctx, cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword)
	if err != nil {
		return unavailable("the Qualys Asset Groups could not be listed: %s", safelog.Line(err.Error()))
	}
	seen := map[string]bool{}
	var scanned []string
	for _, s := range week.Scans {
		for _, t := range s.TargetGroups {
			if !seen[t] {
				seen[t] = true
				scanned = append(scanned, t)
			}
		}
	}
	res := netmap.Check(corp, all, groups, scanned)
	return &vmscan.Coverage{Checked: res.Checked, Covered: res.Covered, Findings: res.Findings, Questions: questions,
		Cleanup: cleanup}
}

// expectedScans is the scan titles expected each week: the flag, else
// VMSCAN_SCANS, else none (every scheduled scan that reports is still
// included; with none expected, only a week with no scan at all is flagged).
func expectedScans(flagValue string) []string {
	raw := strings.TrimSpace(flagValue)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("VMSCAN_SCANS"))
	}
	if raw == "" {
		return nil
	}
	var out []string
	for _, t := range strings.Split(raw, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// mergeTitles is a then b, each title once (ignoring case and spacing).
func mergeTitles(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range append(append([]string(nil), a...), b...) {
		k := strings.ToLower(strings.Join(strings.Fields(t), " "))
		if !seen[k] {
			seen[k] = true
			out = append(out, t)
		}
	}
	return out
}

// collect turns mailbox messages into scans, and records which messages were
// the expected scans' results.
func collect(msgs []graph.Message, expected []string) ([]vmscan.Scan, []mailbox.Processed, []string) {
	var p vmscan.Provider
	var scans []vmscan.Scan
	var seen []mailbox.Processed
	var problems []string
	var done []vmscan.Scan // claimed runs that finished; their companions go too
	for _, m := range msgs {
		// Before the self-sent skip: a lookalike From the mailbox's own address
		// would otherwise fall into it silently. A correctly signed message
		// really is ours and is not checked.
		if !m.SelfVerified && p.Lookalike(m.From, m.Subject) {
			problems = append(problems, fmt.Sprintf(
				"%q has the Qualys results subject but came from %s, so it was not read. "+
					"If the scan is real, its schedule's notification From Address is probably "+
					"set to this mailbox; set it to qualys@qualys.net", short(m.Subject), safelog.Line(m.From)))
			continue
		}
		if m.SelfSent || !p.Recognises(m.From, m.Subject) {
			continue
		}
		// The From address is the sender's claim; read the notice only when
		// the receiving server authenticated it (PrimeSec 10786562).
		if ok, why := m.VouchedFor(); !ok {
			problems = append(problems, fmt.Sprintf(
				"%q claims to come from %s, but %s, so it was not read. If every genuine "+
					"notice says this, mail reaches Exchange Online through a gateway that "+
					"hides the sender; fix the connector, or list the sender's domain in %s",
				short(m.Subject), safelog.Line(m.From), why, graph.UnauthenticatedSendersEnv))
			continue
		}
		body := m.BodyHTML
		if body == "" {
			body = m.BodyText
		}
		s, probs := p.Parse(body)
		for _, pr := range probs {
			problems = append(problems, fmt.Sprintf("%s: %s", short(m.Subject), pr))
		}
		s.MessageID, s.Received = m.ID, m.ReceivedDateTime
		scans = append(scans, s)
		// Claimed for the cleanup only when it is one of the scans this report
		// covers and it parsed into a scan: a notice that did not parse was not
		// reported on, and stays in the inbox for a person, and so does a scan
		// launched by hand.
		if s.Ref != "" && vmscan.Reported(s, expected) {
			seen = append(seen, mailbox.Processed{
				ID: m.ID, Subject: m.Subject, Received: m.ReceivedDateTime,
				AutoReply: m.IsAutoReply(), Owner: mailbox.OwnerVMScan,
			})
			if s.Finished() {
				done = append(done, s)
			}
		}
	}

	// The companions of the runs just claimed: "Scan Completed" and the
	// task-owner notice, for the cleanup to delete. Only for a run that
	// FINISHED - an incomplete run is flagged in the report, and its notices
	// stay in the inbox with it for a person. Never on subject alone: each
	// must match a claimed run (vmscan.Companion.Matches).
	for _, m := range msgs {
		if m.SelfSent || !p.RecognisesCompanion(m.From, m.Subject) {
			continue
		}
		// Claiming one deletes it, so the same sender check applies.
		if ok, _ := m.VouchedFor(); !ok {
			continue
		}
		body := m.BodyHTML
		if body == "" {
			body = m.BodyText
		}
		c := p.ParseCompanion(body)
		for _, s := range done {
			if c.Matches(s) {
				seen = append(seen, mailbox.Processed{
					ID: m.ID, Subject: m.Subject, Received: m.ReceivedDateTime,
					AutoReply: m.IsAutoReply(), Owner: mailbox.OwnerVMScan, Delete: true,
				})
				break
			}
		}
	}
	return scans, seen, problems
}

func short(s string) string { return safelog.LineMax(s, 60) }

func writeSeen(path string, seen []mailbox.Processed) error {
	b, err := json.MarshalIndent(mailbox.Log{Entries: seen}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// doCommitSeen merges a --seen-out file into this lane's processed log.
func doCommitSeen(path string) int {
	dest := mailbox.OwnerLogPath(mailbox.OwnerVMScan)
	if dest == "" {
		return die("FLEET_HOME is not set, so there is no state directory to record in")
	}
	// #nosec G304 -- the runner's own --seen-out file under $FLEET_HOME/state.
	b, err := os.ReadFile(path)
	if err != nil {
		return die("reading %s: %s", safelog.Line(path), safelog.Line(err.Error()))
	}
	var pending mailbox.Log
	if err := json.Unmarshal(b, &pending); err != nil {
		return die("%s does not parse: %s", safelog.Line(path), safelog.Line(err.Error()))
	}
	store := mailbox.NewStore(dest)
	l, err := store.Load()
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	for i := range pending.Entries {
		pending.Entries[i].Owner = mailbox.OwnerVMScan
	}
	store.Record(l, pending.Entries)
	if err := store.Save(l); err != nil {
		return die("saving %s: %s", safelog.Line(dest), safelog.Line(err.Error()))
	}
	logf("seen   : %d notice(s) recorded for the mailbox cleanup", len(pending.Entries))
	return exitOK
}

// doStampTicket fills the ticket slot in reports already written.
func doStampTicket(refPath, htmlPath, textPath string) int {
	ref, err := vmscan.ReadTicketRef(refPath)
	if err != nil {
		logf("ticket : %s unreadable (%s) - the report says the status is unavailable",
			safelog.Line(refPath), safelog.Line(err.Error()))
		ref = nil
	}
	for _, p := range []struct {
		path   string
		isHTML bool
	}{{htmlPath, true}, {textPath, false}} {
		if p.path == "" {
			continue
		}
		// #nosec G304 -- the runner's own report under $FLEET_HOME/state.
		b, err := os.ReadFile(p.path)
		if err != nil {
			return die("reading %s: %s", safelog.Line(p.path), safelog.Line(err.Error()))
		}
		out := vmscan.StampTicket(string(b), p.isHTML, ref)
		// Temp file and rename: a write that fails half-way must leave the
		// unstamped report, not a truncated one the runner then sends.
		tmp := p.path + ".stamp"
		// #nosec G703 -- tmp is the runner's own --out / --text-out report
		// (under $FLEET_HOME/state) plus a fixed suffix, given on the command
		// line by run-vmscan; nothing read from outside chooses it.
		if err := os.WriteFile(tmp, []byte(out), 0o600); err != nil {
			_ = os.Remove(tmp)
			return die("writing %s: %s", safelog.Line(tmp), safelog.Line(err.Error()))
		}
		if err := os.Rename(tmp, p.path); err != nil {
			_ = os.Remove(tmp)
			return die("replacing %s: %s", safelog.Line(p.path), safelog.Line(err.Error()))
		}
	}
	line, _ := vmscan.TicketLine(ref)
	if line == "" {
		line = "no spreadsheet ticket to mention"
	}
	logf("ticket : %s", safelog.Line(line))
	return exitOK
}
