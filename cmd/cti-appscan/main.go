// cti-appscan builds the weekly application-security report from the scan
// notifications that arrived in the CTI mailbox.
//
//	cti-appscan --out report.html --text-out report.txt
//	cti-appscan --since 168h --no-detail      # counts only, no Qualys API
//	cti-appscan --subject-only                # for the runner's subject line
//	cti-appscan --out r.html --seen-out seen.json   # and list the notices read
//	cti-appscan --commit-seen seen.json        # after the send: let cleanup archive them
//	cti-appscan --since 48h --deliveries-out d.json --delivered-log sent.json
//	                                          # the owners lane: which reports to mail
//	cti-appscan --commit-delivered sent.tsv --delivered-log sent.json
//
// # IT DOES NOT SEND
//
// Sending is cti-mailer's job, and cti-mailer holds the recipient gate. This
// writes files; the runner chains them to `cti-mailer --lane was`, which
// resolves WAS_TO against WAS_ALLOW_TO and refuses if either is unset.
//
// Keeping the two apart means a bug here cannot mail anything to anyone, and
// the one component that can send is the one place the allowlist lives.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/appscan"
	"github.com/zany2dmax/cti-agent/internal/cli"
	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/graph"
	"github.com/zany2dmax/cti-agent/internal/health"
	"github.com/zany2dmax/cti-agent/internal/mailbox"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

const (
	exitOK  = 0
	exitErr = 1
)

func main() { os.Exit(run()) }

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "[appscan] "+format+"\n", a...)
}

func die(format string, a ...any) int {
	logf("error  : "+format, a...)
	return exitErr
}

func run() int {
	since := flag.Duration("since", 7*24*time.Hour,
		"how far back to look for scan notifications")
	out := flag.String("out", "", "write the HTML here")
	textOut := flag.String("text-out", "", "write the plain-text version here")
	subjectOnly := flag.Bool("subject-only", false,
		"print the subject line and exit (a full run: every scanner call is made again - "+
			"the runner uses --subject-out instead)")
	subjectOut := flag.String("subject-out", "",
		"also write the subject line here, so the runner need not run a second time "+
			"(and repeat every scanner call) just to learn it")
	noDetail := flag.Bool("no-detail", false,
		"skip the Qualys WAS API; report counts from the notifications only")
	authFailOut := flag.String("auth-fail-out", "",
		"write one line per scan whose configured credential failed to "+
			"authenticate; the runner alerts the operator when this file is "+
			"non-empty. Absent or empty means every credential worked.")
	seenOut := flag.String("seen-out", "",
		"write the scan notifications this report covered here, for "+
			"--commit-seen after the report has been sent")
	commitSeen := flag.String("commit-seen", "",
		"record a --seen-out file in the processed log the mailbox cleanup "+
			"reads, so those notifications can be archived; then exit")
	onlySent := flag.String("only-sent", "",
		"with --commit-seen: record only the notices of scans this key<TAB>ref<TAB>status "+
			"file (the owners lane's sent list) marks sent")
	ticketsOut := flag.String("tickets-out", "",
		"write one Jira ticket's input per application (active findings of Serious or "+
			"above, with where, risk and fix) here, for cti-jira --appscan-tickets")
	ticketSlot := flag.Bool("ticket-slot", false,
		"leave a slot in the report for --stamp-tickets to fill with each application's ticket")
	listApps := flag.Bool("list-apps", false,
		"print a complete app-owners.txt for every web app defined in the scanner - "+
			"owners already on file kept, new apps with a placeholder - and exit")
	listJSON := flag.Bool("json", false,
		"with --list-apps: print the machine-readable listing fleet-owners sync reads "+
			"(each app's id, name and URL host as separate fields, and the live websites "+
			"no web app scans) instead of the owners file")
	stampTickets := flag.String("stamp-tickets", "",
		"stamp the cti-jira --ref-out FILE into the --out and --text-out reports already "+
			"written, using the --tickets-out file, then exit")
	deliveriesOut := flag.String("deliveries-out", "",
		"write which applications' scanner reports to mail to their owners (and which are "+
			"held, and why) here, for cti-appreport --deliveries; scans already in "+
			"--delivered-log are left out")
	resend := flag.String("resend", "",
		"with --deliveries-out: plan only this application (id:N), even if its last scan "+
			"was already sent or held; every hold still applies")
	deliveredLog := flag.String("delivered-log", "",
		"the owners lane's record of the last scan sent or held per application")
	commitDelivered := flag.String("commit-delivered", "",
		"record this file's key<TAB>ref<TAB>status lines in --delivered-log, then exit")
	audit := flag.Bool("audit", false,
		"print every web app the scanner defines with its owner, its newest scan in --since "+
			"and the owners lane's last report for it (from --delivered-log, default "+
			"$FLEET_HOME/state/appowners-sent.json), and a verdict on each, then exit; reads "+
			"the mailbox and the scanner only - nothing is sent or recorded")
	healthOut := flag.String("health-out", "",
		"with --audit: also write the appscan lane's health report here (internal/health: a gap per "+
			"web app that needs a look, each matched to --expected-gaps), for the check-in")
	expectedGaps := flag.String("expected-gaps", health.DefaultDeclarations(),
		"with --audit: the organization's declared gaps (the org pack's expected-gaps.txt, installed)")
	sslGrade := flag.Bool("ssllabs-grade", false,
		"grade every web app's host and every live website with Qualys SSL Labs, oldest grade first, "+
			"within APPSCAN_SSLLABS_MINUTES, and keep the grades in $FLEET_HOME/state/appscan-ssllabs.json "+
			"for the reports; needs --dry-run (list the hosts, test nothing) or --for-real")
	sslRegister := flag.Bool("ssllabs-register", false,
		"register APPSCAN_SSLLABS_EMAIL with SSL Labs, once, by hand; needs --ssllabs-first, "+
			"--ssllabs-last and --dry-run or --for-real")
	sslCheck := flag.Bool("ssllabs-check", false,
		"say whether SSL Labs answers for APPSCAN_SSLLABS_EMAIL, and its limits; read-only")
	sslFirst := flag.String("ssllabs-first", "", "with --ssllabs-register: the first name to register")
	sslLast := flag.String("ssllabs-last", "", "with --ssllabs-register: the last name to register")
	sslOrg := flag.String("ssllabs-org", "", "with --ssllabs-register: the organization (default FLEET_ORG)")
	dryRun := flag.Bool("dry-run", false, "with --ssllabs-grade or --ssllabs-register: show what would be done, do nothing")
	forReal := flag.Bool("for-real", false, "with --ssllabs-grade or --ssllabs-register: do it")
	flag.Parse()

	if *sslGrade || *sslRegister {
		if *sslGrade && *sslRegister {
			return die("--ssllabs-grade and --ssllabs-register are separate steps - one at a time")
		}
		if _, msg := cli.Resolve("cti-appscan", *dryRun, *forReal, false, false, cli.Words{
			DryRun:  "show what would be sent to SSL Labs, and send nothing",
			ForReal: "send it to SSL Labs"}); msg != "" {
			fmt.Fprintln(os.Stderr, msg)
			return 2
		}
	} else if *dryRun || *forReal {
		return die("--dry-run and --for-real go with --ssllabs-grade or --ssllabs-register; the report itself sends nothing")
	}
	if (*sslFirst != "" || *sslLast != "" || *sslOrg != "") && !*sslRegister {
		return die("--ssllabs-first, --ssllabs-last and --ssllabs-org go with --ssllabs-register")
	}

	if *commitDelivered != "" {
		return doCommitDelivered(*commitDelivered, *deliveredLog)
	}
	if *commitSeen != "" {
		return doCommitSeen(*commitSeen, *onlySent)
	}
	if *onlySent != "" {
		return die("--only-sent goes with --commit-seen")
	}
	if *stampTickets != "" {
		return doStampTickets(*stampTickets, *ticketsOut, *out, *textOut)
	}
	if *resend != "" {
		if *deliveriesOut == "" {
			return die("--resend goes with --deliveries-out")
		}
		if !appscan.ValidResendKey(*resend) {
			return die("--resend takes a web app id as id:N, not %q", safelog.Line(*resend))
		}
	}

	// The settings files, so a run by hand gets the same settings systemd
	// gives it.
	// Existing environment always wins.
	//
	// Every other command that reads credentials does this, and this one did
	// not. That - not the runner - was the real cause of "missing required
	// environment variables: CLIENT_ID CLIENT_SECRET GRAPH_MAILBOX TENANT_ID"
	// on a box where all four were set. Making run-appscan source the settings
	// fixed the timer path and left `sudo cti-agent cti-appscan ...` broken,
	// which is the path anyone takes to run a one-off.
	fleetenv.Load()

	if *sslCheck {
		return doSSLCheck()
	}
	if *sslRegister {
		return doSSLRegister(*dryRun, *sslFirst, *sslLast, *sslOrg)
	}

	cfg, err := config.LoadGraphOnly()
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	if err := usePlatform(cfg); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	if *listApps {
		return doListApps(cfg, *listJSON)
	}
	if *sslGrade {
		return doSSLGrade(cfg, *dryRun)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	g := graph.New(cfg.TenantID, cfg.ClientID, cfg.ClientSecret)
	// HTML, not text: the notification parser reads the report link out of
	// its <a href> and the fields off its line breaks, neither of which
	// survives Graph's conversion to text.
	msgs, err := g.RecentMessagesHTML(ctx, cfg.GraphMailbox, cfg.GraphFolder,
		time.Now().Add(-*since))
	if err != nil {
		return die("reading the mailbox: %s", safelog.Line(err.Error()))
	}

	scans, seen, problems := collect(msgs)
	for _, p := range problems {
		logf("warn   : %s", safelog.Line(p))
	}

	// The API is optional by construction. The counts come from the
	// notification emails and need no credentials, so the API being down,
	// rate-limited or unlicensed costs identity, the email-less scans and the
	// per-finding detail - and not the report.
	windowStart := time.Now().Add(-*since)
	// The owners lane needs the scans and nothing else: the report it mails
	// carries the detail, so the per-finding calls would be API budget spent
	// on nothing.
	deliverOnly := *deliveriesOut != "" && *out == "" && *textOut == "" && *ticketsOut == "" &&
		*subjectOut == "" && !*subjectOnly
	if !*noDetail {
		if api := newScanner(cfg); api != nil {
			scans = reconcile(ctx, api, scans, windowStart)
			seen = append(seen, scheduledClaims(msgs, scans)...)
			scans = newestPerApp(scans)
			if *audit {
				return doAudit(ctx, api, scans, *deliveredLog, *since, *healthOut, *expectedGaps)
			}
			if deliverOnly {
				saveSeen(*seenOut, seen)
				return writeDeliveries(*deliveriesOut, *deliveredLog, scans, *resend, *since)
			}
			attachDetail(ctx, api, scans, windowStart)
			if *ticketsOut != "" {
				attachOpen(ctx, api, scans)
			}
			attachRemedies(ctx, api, scans)
		} else {
			seen = append(seen, scheduledClaims(msgs, scans)...)
			scans = newestPerApp(scans)
		}
	} else {
		seen = append(seen, scheduledClaims(msgs, scans)...)
		scans = newestPerApp(scans)
	}
	if *audit {
		return die("--audit needs the scanner's credentials (QUALYS_BASE_URL, QUALYS_USERNAME and " +
			"QUALYS_PASSWORD), and not --no-detail: it lists the scanner's applications")
	}
	if *deliveriesOut != "" {
		if deliverOnly {
			saveSeen(*seenOut, seen)
		}
		if rc := writeDeliveries(*deliveriesOut, *deliveredLog, scans, *resend, *since); rc != exitOK || deliverOnly {
			return rc
		}
	}

	// The only hosts a link may be clickable for. Registered here rather than
	// inside internal/appscan, which is vendor-neutral; forgetting it degrades
	// every link to plain text rather than dropping one or opening the gate.
	for _, p := range providers {
		if h, ok := p.(appscan.PortalHoster); ok {
			appscan.AllowPortalHosts(p.Name(), h.PortalHosts()...)
		}
	}

	// Every web app the scanner defines, read once: for NOT SCANNED THIS WEEK
	// in the report, and the tickets' owner checks below. Nil when it could
	// not be read, and the report then leaves that section out.
	var apps []appscan.App
	appsRead := false
	if lister, _ := newScanner(cfg).(appscan.AppLister); lister != nil && !*noDetail {
		if a, err := lister.Apps(ctx); err != nil {
			logf("warn   : web app list unavailable, so unscanned apps are not listed: %s", safelog.Line(err.Error()))
		} else {
			apps, appsRead = a, true
			if apps == nil {
				apps = []appscan.App{}
			}
			if n := len(appscan.NotScannedApps(apps, scans)); n > 0 {
				logf("apps   : %d of %d web app(s) in the scanner had no scan in the window - see NOT SCANNED THIS WEEK",
					n, len(apps))
			}
		}
	}
	// The SSL Labs grades the --ssllabs-grade step kept; nil when it is off.
	tls, warn := appscan.TLSForReport()
	if warn != "" {
		logf("warn   : %s", safelog.Line(warn))
	}
	block := appscan.RenderReportTLS(scans, apps, tls, time.Now(), *ticketSlot)

	if *subjectOnly {
		fmt.Println(block.Subject)
		return exitOK
	}

	// One Jira ticket's input per application, for cti-jira --appscan-tickets.
	if *ticketsOut != "" {
		// Unreadable owners cost assignment, not safety: a ticket with no
		// assignee is still filed, and says so.
		owners, ownersFrom, err := loadOwners()
		if err != nil {
			logf("warn   : owners unreadable, tickets go out unassigned: %s", safelog.Line(err.Error()))
		}
		tf := appscan.BuildTickets(scans, owners, time.Now())
		// Every web app the scanner defines, not only this week's scans:
		// an application nobody owns is a ticket nobody will be assigned.
		if appsRead {
			for _, a := range apps {
				if id := strings.TrimSpace(a.ID); id != "" {
					tf.ScannerApps = append(tf.ScannerApps, id)
				}
			}
			sort.Strings(tf.ScannerApps)
			sites, asOf := loadSites()
			_, unowned, stale := appscan.OwnersSkeleton(apps, sites, owners)
			for _, a := range unowned {
				tf.Unowned = append(tf.Unowned, a.Name)
			}
			gap, proxied := appscan.Coverage(sites, apps, owners)
			for _, s := range gap {
				ns := appscan.NotScanned{Domain: s.Domain, URL: s.URL}
				if w, ok := owners.ForSite(s.Domain); ok {
					ns.Owner = w.Email
				}
				tf.NotScanned = append(tf.NotScanned, ns)
			}
			for _, p := range proxied {
				tf.ViaStandIn = append(tf.ViaStandIn, appscan.ViaStandIn{Domain: p.Site.Domain,
					AppID: p.App.ID, AppName: p.App.Name, AppHost: appscan.HostOf(p.App.URL)})
			}
			tf.SitesAsOf = asOf
			if n := len(tf.NotScanned); n > 0 {
				logf("coverage: %d live website(s) with no web app in the scanner - see NOT SCANNED", n)
			}
			if len(unowned) > 0 {
				logf("owners : %d web app(s) with no owner - run cti-appscan --list-apps", len(unowned))
			}
			for _, s := range stale {
				logf("owners : %s matches no web app in the scanner", safelog.Line(s))
			}
		}
		for _, t := range tf.Tickets {
			if !t.OwnerListed && t.Skip == "" && len(t.Findings) > 0 {
				logf("owners : %s has no owner in %s - its ticket will be unassigned",
					safelog.Line(t.App), safelog.Line(ownersFrom))
			}
		}
		if err := os.WriteFile(*ticketsOut, tf.JSON(), 0o600); err != nil {
			logf("warn   : could not write %s: %s - no tickets this week",
				safelog.Line(*ticketsOut), safelog.Line(err.Error()))
		} else {
			logf("tickets: %d application(s) written to %s", len(tf.Tickets), safelog.Line(*ticketsOut))
		}
	}

	// The notices this report covered. Written here, committed by the runner
	// only after the send: "the owning lane has seen it" has to mean the
	// report reached its audience, not that a dry run rendered it.
	saveSeen(*seenOut, seen)

	// THE AUTHENTICATION-FAILURE FILE, AND WHY IT IS A FILE.
	//
	// A credential that was configured and did not work is the fleet
	// operator's problem, not the App Dev audience's: nobody writing
	// application code can fix a scanner login. So it has to reach a different
	// person from the one this report is addressed to.
	//
	// This binary does not send mail and must not learn how - cti-mailer holds
	// the only recipient gate in the fleet, and cti-alert is the only
	// escalation channel. So the finding is written to a file and the runner,
	// which already knows how to call cti-alert, decides. Same shape as the
	// cve->ticket map the digest passes to cti-brief, and for the same reason:
	// the component that can talk to the outside world is the one that talks.
	//
	// Empty file, or no file, means no failures. The runner must not treat a
	// missing file as an error, because the overwhelmingly common case is that
	// every credential worked.
	if *authFailOut != "" {
		if err := writeAuthFailures(*authFailOut, scans); err != nil {
			// A warning. The report is the deliverable; losing the alert hint
			// must not cost the weekly mail.
			logf("warn   : could not write %s: %s",
				safelog.Line(*authFailOut), safelog.Line(err.Error()))
		}
	}
	for _, s := range scans {
		if s.Auth.Failed() {
			logf("AUTH FAILED: %s (%s) - the fleet operator needs to know; "+
				"this scan covered less than it was configured to cover",
				safelog.Line(s.App), safelog.Line(s.Auth.Status))
		}
	}

	logf("scans  : %d notification(s) in the last %s", len(scans), *since)
	logf("subject: %s", safelog.Line(block.Subject))

	for _, w := range []struct {
		path, body string
	}{
		{*out, block.HTML},
		{*textOut, block.Text},
		{*subjectOut, block.Subject + "\n"},
	} {
		if w.path == "" {
			continue
		}
		// 0600: this names which applications have open Urgent findings and
		// which are scanned without authentication. Same handling as the VM
		// reports, for the same reason - it is a map of where to look.
		if err := os.WriteFile(w.path, []byte(w.body), 0o600); err != nil {
			return die("writing %s: %s", safelog.Line(w.path), safelog.Line(err.Error()))
		}
		logf("wrote  : %s", safelog.Line(w.path))
	}
	if *out == "" && *textOut == "" {
		fmt.Print(block.Text)
	}
	return exitOK
}

// writeAuthFailures records the scans whose credential did not work.
//
// Always written, even when empty. A file that exists and is empty says "this
// run checked and found none"; an absent file says "this run did not check",
// and the runner cannot tell those apart if the empty case is skipped. That
// distinction is the whole value of the file - a lane that quietly stops
// reporting failures looks exactly like a lane with no failures, which is the
// mistake this fleet has made more than once.
//
// 0600 and one line per application, no counts: it names which applications
// exist and which of them has a broken scanner credential, which is the same
// class of information as the report itself.
func writeAuthFailures(path string, scans []appscan.ScanResult) error {
	var b strings.Builder
	for _, s := range scans {
		if !s.Auth.Failed() {
			continue
		}
		status := s.Auth.Status
		if status == "" {
			status = "no authentication status in the notification"
		}
		// Tab-separated and sanitised. The runner puts this in a --reason
		// argument that reaches an email and a journal, and both fields come
		// from a vendor email.
		fmt.Fprintf(&b, "%s\t%s\t%s\n",
			safelog.Line(s.App), safelog.Line(s.Auth.Record), safelog.Line(status))
	}
	return os.WriteFile(path, []byte(b.String()), 0o600)
}

// loadOwners reads the configured owner source (owners.db's snapshot, or
// app-owners.txt until there is one) and logs what it could not use.
func loadOwners() (appscan.Owners, string, error) {
	o, src, problems, err := appscan.LoadConfiguredOwners()
	if err != nil {
		return o, src.Name(), err
	}
	for _, p := range problems {
		logf("owners : %s", safelog.Line(p))
	}
	return o, src.Name(), nil
}

// writeDeliveries writes the owners lane's plan.
// resend, when set, narrows the plan to that one application and forgets its
// last entry in the log, so a scan already sent or held is planned again.
func writeDeliveries(path, logPath string, scans []appscan.ScanResult, resend string, since time.Duration) int {
	if logPath == "" {
		return die("--deliveries-out needs --delivered-log: without it every run would mail every report again")
	}
	done, err := appscan.LoadDeliveredLog(logPath)
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	// Fatal here: these owners decide who is mailed, and a plan made
	// without them would hold every report as "no owner".
	owners, _, err := loadOwners()
	if err != nil {
		return die("owners unreadable, nothing planned: %s", safelog.Line(err.Error()))
	}
	if resend != "" {
		scans, done = appscan.ForResend(scans, done, resend)
		if len(scans) == 0 {
			return die("nothing to resend: no scan of %s in the last %s. A scan is found from its notice "+
				"in the mailbox, or from the scanner's scan list when that is reachable and the app "+
				"has no notice in the window; a longer --since may find it", safelog.Line(resend), since)
		}
		logf("resend : %s, scan %s, even if it was sent or held before", safelog.Line(resend), safelog.Line(appscan.ScanRef(scans[0])))
	}
	f := appscan.BuildDeliveries(scans, owners, done, time.Now())
	send := 0
	for _, d := range f.Deliveries {
		if d.Hold == "" {
			send++
			continue
		}
		logf("hold   : %s: %s", safelog.Line(d.App), safelog.Line(d.Hold))
	}
	if err := os.WriteFile(path, f.JSON(), 0o600); err != nil {
		return die("writing %s: %s", safelog.Line(path), safelog.Line(err.Error()))
	}
	logf("owners : %d report(s) to send, %d held, of %d new scan(s)", send, len(f.Deliveries)-send, len(f.Deliveries))
	return exitOK
}

func doCommitDelivered(path, logPath string) int {
	if logPath == "" {
		return die("--commit-delivered needs --delivered-log")
	}
	// #nosec G304 -- the runner's own file
	fh, err := os.Open(path)
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	defer func() { _ = fh.Close() }()
	n, bad, err := appscan.CommitDelivered(logPath, fh, time.Now())
	for _, b := range bad {
		logf("warn   : %s: %s", safelog.Line(path), safelog.Line(b))
	}
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	logf("owners : %d application(s) recorded in %s", n, safelog.Line(logPath))
	return exitOK
}

// providers is every scanner this lane understands.
//
// A slice rather than a single value so adding Invicti or Wiz is one entry and
// a parser, with nothing else to change: the loop below asks each in turn
// whether a message is theirs.

// collect turns mailbox messages into scan results.
func collect(msgs []graph.Message) ([]appscan.ScanResult, []mailbox.Processed, []string) {
	var scans []appscan.ScanResult
	var seenMsgs []mailbox.Processed
	var problems []string
	seen := map[string]bool{}

	for _, m := range msgs {
		// Before the self-sent skip, which a lookalike from the mailbox's own
		// address would otherwise fall into silently - SelfSent is also set,
		// unsigned, for anything From the mailbox. A correctly signed message
		// really is ours and is not checked.
		if !m.SelfVerified {
			if why := lookalike(m); why != "" {
				problems = append(problems, why)
				continue
			}
		}
		// Our own mail is never input. The weekly report is not delivered to
		// this mailbox, but the daily digest is, and a lane that reads its own
		// output is a bug this fleet has already had once.
		if m.SelfSent {
			continue
		}
		for _, p := range providers {
			if !p.Recognises(m.From, m.Subject) {
				continue
			}
			// The From address is the sender's claim. A notice is read only
			// when the receiving server authenticated it (PrimeSec 10786562),
			// and an unauthenticated one stays in the inbox for a person.
			if ok, why := m.VouchedFor(); !ok {
				problems = append(problems, unvouched(m, why))
				break
			}
			body := m.BodyHTML
			if body == "" {
				body = m.BodyText
			}
			s, probs := p.Parse(body)
			// Claimed for the mailbox cleanup only when it parsed into a scan
			// this report covers - a notice that did not parse was not reported
			// on, and stays in the inbox for a person. Duplicates of a parsed
			// scan are claimed too: each is a message this lane has read.
			if appscan.WellFormed(p, s.Reference) {
				seenMsgs = append(seenMsgs, mailbox.Processed{
					ID: m.ID, Subject: m.Subject, Received: m.ReceivedDateTime,
					AutoReply: m.IsAutoReply(), Owner: mailbox.OwnerAppScan,
					// The scanner's own reference only, never the title@time
					// fallback: --only-sent matches it against the owners
					// lane's sent list, and a guess that matched the wrong
					// scan would archive a notice nobody was sent.
					Ref: strings.TrimSpace(s.Reference),
				})
			}
			for _, pr := range probs {
				problems = append(problems,
					fmt.Sprintf("%s: %s", shortSubject(m.Subject), pr))
			}
			if s.Reference == "" {
				// Without it the same notification cannot be recognised twice,
				// and Graph does return duplicates.
				problems = append(problems, shortSubject(m.Subject)+
					": no scan reference, so this result is not deduplicated")
			} else if seen[s.Reference] {
				continue
			}
			seen[s.Reference] = true

			if s.Finished.IsZero() {
				s.Finished = m.ReceivedDateTime
			}
			scans = append(scans, s)
			break
		}
	}

	// NOT deduplicated per application here. That happens after
	// reconciliation, when each result can be keyed on the scanner's own
	// application id rather than a name derived from the scan title.
	return scans, seenMsgs, problems
}

// scheduledClaims returns the "scheduled to start" notices of the runs in
// scans, for the cleanup to delete. Call it AFTER reconciliation: a notice
// format that says only "Finished" is not known complete until the scanner's
// scan list confirms it, so pairing before reconcile left those notices in
// the inbox. Only for a run that completed - a faulty run is flagged in the
// report and its notices stay with it for a person, as does a run that never
// completed - only vouched messages, and only when the notice matches the run
// (appscan.ScheduledFor), never on its subject alone.
func scheduledClaims(msgs []graph.Message, scans []appscan.ScanResult) []mailbox.Processed {
	var done []appscan.ScanResult
	for _, s := range scans {
		if s.Complete && !s.Fault() {
			done = append(done, s)
		}
	}
	var out []mailbox.Processed
	if len(done) == 0 {
		return out
	}
	for _, m := range msgs {
		if m.SelfSent {
			continue
		}
		for _, p := range providers {
			r, ok := p.(appscan.ScheduledNoticeReader)
			if !ok || !r.RecognisesScheduled(m.From, m.Subject) {
				continue
			}
			if vouched, _ := m.VouchedFor(); !vouched {
				// Not claimed, so not deleted. One problem line per message
				// is enough, and the results loop has the reason already
				// when it matters; a scheduled notice changes no count.
				break
			}
			body := m.BodyHTML
			if body == "" {
				body = m.BodyText
			}
			title, launch := r.ParseScheduled(body)
			for _, s := range done {
				if appscan.ScheduledFor(title, launch, s) {
					out = append(out, mailbox.Processed{
						ID: m.ID, Subject: m.Subject, Received: m.ReceivedDateTime,
						AutoReply: m.IsAutoReply(), Owner: mailbox.OwnerAppScan, Delete: true,
						Ref: strings.TrimSpace(s.Reference),
					})
					break
				}
			}
			break
		}
	}
	return out
}

// lookalike explains a message that has a provider's notice subject but not
// its sender, or returns "". Not parsed and not claimed, so it stays in the
// inbox; the scan list, when there is one, still reports the scan itself.
func lookalike(m graph.Message) string {
	for _, p := range providers {
		d, ok := p.(appscan.LookalikeDetector)
		if !ok || !d.Lookalike(m.From, m.Subject) {
			continue
		}
		return fmt.Sprintf("%s: has the %s notice subject but came from %s, so it "+
			"was not read. If the scan is real, the scanner account that launched "+
			"it probably has its notification sender set to this address - fix "+
			"that in the scanner; this lane will not trust the sender",
			shortSubject(m.Subject), p.Name(), safelog.Line(m.From))
	}
	return ""
}

// unvouched explains a notice from a scanner's address that the receiving
// server did not authenticate. Not parsed and not claimed, so it stays in the
// inbox for a person.
func unvouched(m graph.Message, why string) string {
	return fmt.Sprintf("%s: claims to come from %s, but %s, so it was not read. "+
		"If every genuine notice says this, mail reaches Exchange Online through "+
		"a gateway that hides the sender; fix the connector, or list the sender's domain in %s",
		shortSubject(m.Subject), safelog.Line(m.From), why, graph.UnauthenticatedSendersEnv)
}

// writeSeen writes the notices a report covered, 0600: subject lines from a
// security mailbox.
func writeSeen(path string, seen []mailbox.Processed) error {
	b, err := json.MarshalIndent(mailbox.Log{Entries: seen}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// saveSeen writes --seen-out when it was asked for. A warning, not a failure:
// the report is the deliverable, and an unwritten list only leaves those
// notices in the inbox until a later run records them.
func saveSeen(path string, seen []mailbox.Processed) {
	if path == "" {
		return
	}
	if err := writeSeen(path, seen); err != nil {
		logf("warn   : could not write %s: %s - these notifications "+
			"stay in the inbox until a later run records them", safelog.Line(path),
			safelog.Line(err.Error()))
	}
}

// sentRefs reads the owners lane's key<TAB>ref<TAB>status file and returns
// the refs of the scans marked "sent". Held scans are left out: their owners
// got nothing, so their notices wait for the weekly report.
func sentRefs(path string) (map[string]bool, error) {
	// #nosec G304 -- the runner's own sent list under $FLEET_HOME
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	refs := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) < 3 {
			continue
		}
		if ref := strings.TrimSpace(f[1]); ref != "" && strings.TrimSpace(f[2]) == "sent" {
			refs[ref] = true
		}
	}
	return refs, nil
}

// doCommitSeen merges a --seen-out file into this lane's processed log. With
// onlySent, only the companion notices (Delete) whose Ref is a scan that file
// marks sent; results notices wait for the weekly report.
func doCommitSeen(path, onlySent string) int {
	dest := mailbox.OwnerLogPath(mailbox.OwnerAppScan)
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
	if onlySent != "" {
		refs, err := sentRefs(onlySent)
		if err != nil {
			return die("reading %s: %s", safelog.Line(onlySent), safelog.Line(err.Error()))
		}
		kept := pending.Entries[:0]
		for _, e := range pending.Entries {
			// Only the companion notices (Delete), which no report uses. A
			// scan's RESULTS notice is the weekly's only source of counts, so
			// it stays in the inbox until the weekly has read and recorded it:
			// claiming it here had the cleanup archive it two days later, and
			// the Friday weekly then had no counts for 12 of 13 applications.
			if e.Ref != "" && refs[e.Ref] && e.Delete {
				kept = append(kept, e)
			}
		}
		pending.Entries = kept
	}
	for i := range pending.Entries {
		pending.Entries[i].Owner = mailbox.OwnerAppScan
	}
	store.Record(l, pending.Entries)
	if err := store.Save(l); err != nil {
		return die("saving %s: %s", safelog.Line(dest), safelog.Line(err.Error()))
	}
	logf("seen   : %d notification(s) recorded for the mailbox cleanup", len(pending.Entries))
	return exitOK
}

// newestPerApp keeps one scan per application: the newest. An application
// scanned twice in a week would otherwise appear twice with different
// numbers, and a reader has no way to tell which is current.
//
// Keyed on the scanner's application id when reconciliation supplied one,
// and on the whitespace-collapsed lower-cased name otherwise. Real names carry
// trailing and doubled spaces, which made one application two.
func newestPerApp(scans []appscan.ScanResult) []appscan.ScanResult {
	when := func(s appscan.ScanResult) time.Time {
		if !s.Finished.IsZero() {
			return s.Finished
		}
		return s.Started
	}
	sort.SliceStable(scans, func(i, j int) bool {
		return when(scans[i]).After(when(scans[j]))
	})
	var out []appscan.ScanResult
	seen := map[string]bool{}
	for _, s := range scans {
		// AppKey falls back to the notification's id, which is enough to tell
		// two runs of one application apart even with no scan list.
		key := "id:" + s.AppKey()
		if s.AppKey() == "" {
			key = "name:" + strings.ToLower(strings.Join(strings.Fields(s.App), " "))
		}
		if s.AppKey() == "" && strings.TrimSpace(s.App) == "" {
			key = ""
		}
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	return out
}

// reconcile joins the notifications to the WAS scan list.
//
// A failure is a warning and the email-only results go on unchanged: the
// counts are in the notifications, and losing the scan list costs the real
// application names, the email-less scans and the id-keyed detail lookup.
func reconcile(ctx context.Context, sc appscan.Scanner, scans []appscan.ScanResult, since time.Time) []appscan.ScanResult {
	r, ok := sc.(appscan.Reconciler)
	if !ok {
		return scans
	}
	out, rec, err := r.Reconcile(ctx, scans, since)
	if err != nil {
		logf("warn   : %s scan list unavailable, reporting from the notifications only: %s",
			sc.Name(), safelog.Line(err.Error()))
		return scans
	}
	if rec.NoPortal {
		logf("note   : the scanner's address does not map to a known web UI host, so " +
			"report links stay plain text from the notifications")
	}
	added := len(out) - len(scans)
	logf("scans  : %d in the %s scan list, %d matched a notification, %d added "+
		"with no notification, %d skipped (discovery, in flight, or on-demand faults)",
		rec.Listed, sc.Name(), rec.Matched, added, rec.Skipped)
	for _, ref := range rec.Unmatched {
		// The reference is a scanner identifier, not text from the mail body.
		logf("warn   : notification for %s has no match in the scan list - "+
			"its counts are kept; it was probably launched before the list window",
			safelog.Line(ref))
	}
	for _, ref := range rec.IDMismatch {
		logf("warn   : notification for %s names a different application id from "+
			"the scan list - the scan list's is used; check the notice is genuine",
			safelog.Line(ref))
	}
	return out
}

// attachDetail fills in per-finding detail.
//
// Every failure here is a warning, never fatal. The report is already useful
// without it, and a lane that produces nothing because an API was slow is
// worse than one that produces counts.
func attachDetail(ctx context.Context, sc appscan.Scanner, scans []appscan.ScanResult, since time.Time) {
	api, ok := sc.(appscan.DetailFetcher)
	if !ok {
		return
	}
	for i := range scans {
		// No detail for a scan we have no notification for: there are no
		// counts to explain, and an empty findings list would read as "none".
		if scans[i].Provider != sc.Name() || scans[i].NoNotification {
			continue
		}
		if scans[i].AppID == "" {
			logf("note   : %s has no application id (no scan-list match), so detail "+
				"is looked up by a name derived from the scan title and may come back empty",
				safelog.Line(scans[i].App))
		}
		f, err := api.Findings(ctx, scans[i], since)
		if err != nil {
			logf("warn   : no detail for %s: %s",
				safelog.Line(scans[i].App), safelog.Line(err.Error()))
			continue
		}
		scans[i].Findings = f
	}
}

// attachOpen fetches every finding the scanner still holds open, for the
// tickets. Only for applications the scan list identified: a lookup by a
// name derived from a scan title can come back empty without error, and
// empty here would tell a ticket everything was fixed.
func attachOpen(ctx context.Context, sc appscan.Scanner, scans []appscan.ScanResult) {
	api, ok := sc.(appscan.OpenFetcher)
	if !ok {
		return
	}
	for i := range scans {
		if scans[i].Provider != sc.Name() || scans[i].NoNotification || scans[i].AppID == "" {
			continue
		}
		f, err := api.OpenFindings(ctx, scans[i])
		if err != nil {
			logf("warn   : open findings unavailable for %s - its ticket is left alone this week: %s",
				safelog.Line(scans[i].App), safelog.Line(err.Error()))
			continue
		}
		scans[i].Open, scans[i].OpenFetched = f, true
	}
}

// attachRemedies fills each finding's fix from the KnowledgeBase, one lookup
// for every QID in the week. A failure is a warning: the tickets still go,
// and each finding without a fix says so.
func attachRemedies(ctx context.Context, sc appscan.Scanner, scans []appscan.ScanResult) {
	api, ok := sc.(appscan.RemedyFetcher)
	if !ok {
		return
	}
	var ids []string
	for _, s := range scans {
		for _, f := range s.Findings {
			ids = append(ids, f.ID)
		}
		for _, f := range s.Open {
			ids = append(ids, f.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	rem, err := api.Remedies(ctx, ids)
	if err != nil {
		logf("warn   : remediation text incomplete: %s", safelog.Line(err.Error()))
	}
	n := 0
	for i := range scans {
		for _, list := range [][]appscan.Finding{scans[i].Findings, scans[i].Open} {
			for j := range list {
				if r, ok := rem[list[j].ID]; ok {
					list[j].Remedy = &r
					n++
				}
			}
		}
	}
	logf("fixes  : remediation text for %d of the week's findings, %d QID(s) looked up", n, len(rem))
}

// doListApps prints a complete owners file to stdout. Read-only: one WAS
// search, and the current owners file. Redirect it, edit the placeholders,
// install it.
func doListApps(cfg config.Config, asJSON bool) int {
	api, _ := newScanner(cfg).(appscan.AppLister)
	if api == nil {
		return die("--list-apps needs the scanner's credentials (QUALYS_BASE_URL, QUALYS_USERNAME and QUALYS_PASSWORD) and a scanner that can list its applications")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	apps, err := api.Apps(ctx)
	if err != nil {
		return die("listing the web apps: %s", safelog.Line(err.Error()))
	}
	owners, _, err := loadOwners()
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	sites, asOf := loadSites()
	if asJSON {
		// For fleet-owners sync, which acts on it as root: no field is read
		// out of another, so a web app's name cannot pose as its URL.
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(appscan.NewAppListing(apps, sites, !asOf.IsZero() || len(sites) > 0, owners)); err != nil {
			return die("writing the listing: %s", safelog.Line(err.Error()))
		}
		return exitOK
	}
	text, unowned, stale := appscan.OwnersSkeleton(apps, sites, owners)
	fmt.Print(text)
	gap, proxied := appscan.Coverage(sites, apps, owners)
	logf("apps   : %d web app(s) in the scanner, %d with no owner yet, %d live website(s) not scanned, "+
		"%d covered only via a stand-in (covers=), %d owners-file line(s) matching nothing",
		len(apps), len(unowned), len(gap), len(proxied), len(stale))
	return exitOK
}

// loadSites reads the domains lane's live websites. Missing or old is said,
// never fatal: the coverage check is extra, not the lane.
func loadSites() ([]appscan.Site, time.Time) {
	path := appscan.DefaultSitesFile()
	if path == "" {
		logf("coverage: FLEET_HOME not set - live websites not checked against the scanner")
		return nil, time.Time{}
	}
	sites, asOf, err := appscan.LoadSites(path)
	if err != nil {
		logf("coverage: no domains-lane website list (%s) - live websites not checked; "+
			"run-domains writes it weekly", safelog.Line(err.Error()))
		return nil, time.Time{}
	}
	if age := time.Since(asOf); age > 15*24*time.Hour {
		logf("coverage: the website list is from %s, %d days old - is the domains lane running?",
			asOf.Format("2006-01-02"), int(age.Hours()/24))
	}
	return sites, asOf
}

// doStampTickets fills the tickets slot in reports already written.
func doStampTickets(refPath, ticketsPath, htmlPath, textPath string) int {
	if ticketsPath == "" {
		return die("--stamp-tickets needs --tickets-out naming the tickets file written earlier")
	}
	var tf appscan.TicketsFile
	if err := ticketref.Read(ticketsPath, &tf); err != nil {
		return die("reading %s: %s", safelog.Line(ticketsPath), safelog.Line(err.Error()))
	}
	var refs struct {
		Apps map[string]ticketref.Ref `json:"apps"`
	}
	var apps map[string]ticketref.Ref
	if err := ticketref.Read(refPath, &refs); err != nil {
		logf("tickets: %s unreadable (%s) - the report says their status is unavailable",
			safelog.Line(refPath), safelog.Line(err.Error()))
	} else {
		apps = refs.Apps
		if apps == nil {
			apps = map[string]ticketref.Ref{}
		}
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
		out := appscan.StampTickets(string(b), p.isHTML, tf, apps)
		tmp := p.path + ".stamp"
		// #nosec G703 -- tmp is the runner's own --out / --text-out report
		// (under $FLEET_HOME/state) plus a fixed suffix, given on the command
		// line by run-domains / run-appscan; nothing read from outside chooses it.
		if err := os.WriteFile(tmp, []byte(out), 0o600); err != nil {
			_ = os.Remove(tmp)
			return die("writing %s: %s", safelog.Line(tmp), safelog.Line(err.Error()))
		}
		if err := os.Rename(tmp, p.path); err != nil {
			_ = os.Remove(tmp)
			return die("replacing %s: %s", safelog.Line(p.path), safelog.Line(err.Error()))
		}
	}
	logf("tickets: stamped %d application(s) into the report", len(tf.Tickets))
	return exitOK
}

// shortSubject keeps a vendor subject to one readable line in a log.
//
// Subjects come from outside and reach a log that a person reads; safelog
// handles the injection problem, this handles the length.
func shortSubject(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 60 {
		s = s[:60] + "..."
	}
	return s
}

// doAudit is --audit: every web app the scanner defines, joined to its owner,
// its newest scan in the window (the same scans the weekly report reads) and
// the owners lane's last entry for it. It prints and exits; nothing is sent
// or recorded, and the delivered log is only read.
func doAudit(ctx context.Context, sc appscan.Scanner, scans []appscan.ScanResult, logPath string,
	window time.Duration, healthOut, gapsPath string) int {
	lister, ok := sc.(appscan.AppLister)
	if !ok {
		return die("--audit: the %s scanner cannot list its applications", sc.Name())
	}
	apps, err := lister.Apps(ctx)
	if err != nil {
		return die("--audit: the scanner's application list: %s", safelog.Line(err.Error()))
	}
	owners, ownersFrom, err := loadOwners()
	if err != nil {
		logf("warn   : owners unreadable (%s), so every app shows no owner: %s",
			safelog.Line(ownersFrom), safelog.Line(err.Error()))
	}
	if logPath == "" {
		if home := os.Getenv("FLEET_HOME"); home != "" {
			logPath = filepath.Join(home, "state", "appowners-sent.json")
		}
	}
	var delivered appscan.DeliveredLog
	if logPath != "" {
		if delivered, err = appscan.LoadDeliveredLog(logPath); err != nil {
			logf("warn   : %s unreadable, so no report is shown as sent: %s",
				safelog.Line(logPath), safelog.Line(err.Error()))
		}
	}
	rows := appscan.Audit(apps, scans, owners, delivered)
	// The organization's declared gaps. Unreadable or malformed is an error,
	// not "none": a skipped declaration would turn a chosen gap into an
	// accident, or an accident into a chosen one.
	decls, err := health.LoadDeclarations(gapsPath)
	if err != nil {
		return die("--expected-gaps: %s", safelog.Line(err.Error()))
	}
	rep := appscan.HealthReport(rows, decls, window, time.Now(), tlsGaps(apps)...)
	if healthOut != "" {
		if err := health.Write(healthOut, rep); err != nil {
			return die("--health-out: %s", safelog.Line(err.Error()))
		}
	}
	fmt.Print(appscan.RenderAudit(rows, window))
	return exitOK
}
