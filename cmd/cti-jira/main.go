// cti-jira files and tracks remediation tickets for confirmed exposure.
//
//	cti-jira --check                      # read-only: auth, project, required fields
//	cti-jira --test-ticket                # dry run: print the ticket, create nothing
//	cti-jira --test-ticket --for-real     # actually create ONE labelled test ticket
//
// # WHY --for-real AND NOT --dry-run
//
// The default is the safe direction, which means the flag has to be the
// dangerous one. cti-mailbox learned this the same way: a --dry-run flag means
// forgetting it sends, and the cost of forgetting here is a ticket in a
// project IT watches. So nothing is created unless the operator says so in the
// command line, and the output says which mode it ran in either way.
//
// This command does not yet read the digest. It exists so that the Jira
// connection, the project configuration and the ticket format can each be
// verified separately, before anything automatic is pointed at a real finding.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/cli"
	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/jira"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/vulnlookup"
	"github.com/zany2dmax/cti-agent/internal/vulnlookup/providers"
)

const (
	exitOK      = 0
	exitFailure = 1
	// exitScope is a follow-up that refused to write because the host scope
	// matched no host on any ticket. Its own code, so run-digest can tell the
	// operator without treating a Jira outage the same way. 2 is a usage error.
	exitScope = 3
)

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "[jira] "+format+"\n", a...)
}

func die(format string, a ...any) int {
	logf("ERROR: "+format, a...)
	return exitFailure
}

func main() { os.Exit(run()) }

func run() int {
	check := flag.Bool("check", false,
		"read-only: verify credentials, project, issue type and required fields")
	testTicket := flag.Bool("test-ticket", false,
		"build a clearly-labelled test ticket")
	forReal := flag.Bool("for-real", false,
		"write to Jira: create, comment, close")
	dryRun := flag.Bool("dry-run", false,
		"show what would be written to Jira and write nothing")
	fromEnriched := flag.String("from-enriched", "",
		"file tickets for the present KEV, Sev5 and CVSS 9.0+ findings in this enriched JSON")
	approve := flag.Bool("approve", false,
		"also file the findings that would otherwise wait for a human: "+
			"Sev5 findings that are not on CISA KEV")
	followUpFlag := flag.Bool("follow-up", false,
		"with --from-enriched: also re-check every open fleet ticket against "+
			"the scanner, whether or not its CVE is in today's mail, and comment "+
			"on spread, on reaching zero, or once on closed-but-still-detected")
	domainsActions := flag.String("domains-actions", "",
		"file the DNS changes in this cti-domains --actions-out JSON as ONE lock-down "+
			"ticket, or comment on the one already open when the list has changed")
	vmscanFixes := flag.String("vmscan-fixes", "",
		"file the spreadsheet rows in this cti-vmscan --fixes-out JSON as ONE ticket for the help desk "+
			"to assign to the network team, or comment on the one already open when the list has changed")
	defenderPaths := flag.String("defender-paths", "",
		"file or update ONE ticket per Defender for Cloud attack path from this cti-defender --tickets-out JSON "+
			"(URGENT when a CVE on it is on CISA KEV), and comment on the ticket of a path that closed")
	defenderAlerts := flag.String("defender-alerts", "",
		"file, comment on or close ONE ticket per resource per day of Defender for Cloud High alerts from this "+
			"cti-defender --alerts --tickets-out JSON (always URGENT); the ticket closes when every alert on it is "+
			"closed in Defender, if the project is in JIRA_ALLOW_CLOSE")
	assessTickets := flag.String("assess-tickets", "",
		"file or update ONE ticket per action on the compromise assessment's top list from this "+
			"cti-assess --tickets-out JSON; a second run on the same deck changes nothing")
	appscanTickets := flag.String("appscan-tickets", "",
		"file or update ONE ticket per application from this cti-appscan --tickets-out JSON, "+
			"assigned to the owner in app-owners.txt")
	refOut := flag.String("ref-out", "",
		"with --domains-actions: write what happened to the lock-down ticket (key, "+
			"status, action) here as JSON, for cti-domains --stamp-ticket; with "+
			"--vmscan-fixes, the same for the spreadsheet ticket, for cti-vmscan --stamp-ticket; with "+
			"--appscan-tickets, one entry per application for cti-appscan --stamp-tickets; with "+
			"--defender-paths, one entry per path for cti-defender --stamp-tickets; with --defender-alerts, one entry "+
			"per ticket group for cti-defender --alerts --stamp-tickets; with --assess-tickets, one entry per action for "+
			"cti-assess --stamp-tickets")
	appscanReports := flag.String("appscan-reports", "",
		"with --appscan-tickets: a cti-appreport --out-dir; each application's zipped "+
			"scanner report listed in its reports.json is attached when its ticket is "+
			"filed or its findings change")
	appscanTest := flag.String("appscan-test", "",
		"with --appscan-tickets: preview, or with --for-real file, ONE clearly-labelled test "+
			"ticket for this scanner web-app id - what a developer would get, with the report "+
			"from --appscan-reports attached; unassigned, never tracked by the weekly run")
	appscanCloseTest := flag.String("appscan-close-test", "",
		"preview, or with --for-real close, ONE ticket filed by --appscan-test (label "+
			"cti-agent-test): the single labelled real test of how the weekly run closes the "+
			"ticket of a retired application. Needs JIRA_ALLOW_CLOSE; refuses any other ticket")
	appscanCommentProbe := flag.String("appscan-comment-probe", "",
		"with --appscan-tickets and --appscan-test: post the weekly comment for that application onto "+
			"this TEST ticket (filed by --appscan-test) and, if the gateway refuses it, bisect it by line "+
			"to name the refused text. Preview unless --for-real")
	list := flag.Bool("list", false,
		"read-only: list the fleet's open tickets (key, status, age, assignee, kind, summary); "+
			"needs no mode and not the write gate")
	listAll := flag.Bool("all", false, "with --list: include closed tickets too")
	listJSON := flag.Bool("json", false, "with --list: machine-readable output")
	postFixSteps := flag.Bool("post-fix-steps", false,
		"comment ONCE on each open fleet CVE ticket that has no fix steps yet (filed before "+
			"they were added) with the scanner's fix steps and today's host CSV; recorded on the "+
			"ticket so it is never posted twice. The dry run prints each comment")
	flag.Parse()

	if (*listAll || *listJSON) && !*list {
		return die("--all and --json go with --list")
	}
	if *postFixSteps && (*list || *check || *testTicket || *fromEnriched != "" || *followUpFlag ||
		*domainsActions != "" || *vmscanFixes != "" || *defenderPaths != "" || *defenderAlerts != "" || *assessTickets != "" || *appscanTickets != "" || *appscanCloseTest != "") {
		return die("--post-fix-steps runs on its own: it cannot be combined with another action")
	}
	if *list && (*check || *testTicket || *fromEnriched != "" || *followUpFlag || *domainsActions != "" || *vmscanFixes != "" ||
		*defenderPaths != "" || *defenderAlerts != "" || *assessTickets != "" || *appscanTickets != "" || *appscanCloseTest != "" || *dryRun || *forReal) {
		return die("--list reads and stops: it cannot be combined with another action or with --dry-run/--for-real")
	}
	if *appscanCommentProbe != "" && (*appscanTest == "" || *appscanTickets == "") {
		return die("--appscan-comment-probe needs --appscan-tickets and --appscan-test (which application's comment to post)")
	}
	if *appscanTest != "" && *appscanTickets == "" {
		return die("--appscan-test needs --appscan-tickets (the cti-appscan --tickets-out file)")
	}
	if !*check && !*list && !*testTicket && *fromEnriched == "" && !*followUpFlag && *domainsActions == "" &&
		*vmscanFixes == "" && *defenderPaths == "" && *defenderAlerts == "" && *assessTickets == "" && *appscanTickets == "" && *appscanCloseTest == "" && !*postFixSteps {
		flag.Usage()
		return die("nothing to do - pass --check, --list, --test-ticket, --from-enriched, --follow-up, " +
			"--domains-actions, --vmscan-fixes, --defender-paths, --defender-alerts, --assess-tickets, --appscan-tickets, --appscan-close-test or --post-fix-steps")
	}
	// --check and --list only read. Everything else writes tickets, so it is told how.
	if !*check && !*list {
		if _, msg := cli.Resolve("cti-jira", *dryRun, *forReal, false, false, cli.Words{
			DryRun:  "show what would be written to Jira and write nothing",
			ForReal: "write to Jira: create, comment, close"}); msg != "" {
			fmt.Fprintln(os.Stderr, msg)
			return 2
		}
	}

	// The settings files (FLEET_ENV_FILES), then the environment wins, same
	// as every other lane. A missing file is zero variables, not an error:
	// the lane may be configured entirely from the unit's Environment= lines.
	if n := fleetenv.Load(); n > 0 {
		logf("config: %s (%d variables)", safelog.Line(fleetenv.Sources()), n)
	}

	// The Defender and assessment tickets look nothing up in the scanner, and
	// their units are not given its login (scripts/settings-manifest).
	loadConfig := config.LoadJira
	if *defenderPaths != "" || *defenderAlerts != "" || *assessTickets != "" {
		loadConfig = config.LoadJiraOnly
	}
	cfg, err := loadConfig()
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}

	prio = prioritiesOf(cfg)
	if bad := jira.SetTrustedReporters(cfg.JiraTrustedReporters); len(bad) > 0 {
		logf("WARNING: JIRA_TRUSTED_REPORTERS: ignoring %s (Jira account ids only)", safelog.Line(strings.Join(bad, ", ")))
	}
	c := jira.New(cfg.JiraBaseURL, cfg.JiraEmail, cfg.JiraAPIToken)
	if cfg.JiraCloudID != "" {
		// A scoped API token is refused at the site URL; it must go through
		// the gateway. Unset, nothing changes: calls go to JIRA_BASE_URL.
		gw, err := jira.CloudGateway(cfg.JiraCloudID)
		if err != nil {
			return die("%s", err.Error())
		}
		c.APIBase = gw
		logf("jira: API calls via the Atlassian gateway (JIRA_CLOUD_ID set); links use JIRA_BASE_URL")
	}
	// Two minutes covers the morning path's handful of tickets. The follow-up
	// makes one scanner lookup and up to three Jira calls per open ticket, and
	// a deadline that cut it off part-way would re-check a sample while the
	// log said the pass ran.
	budget := 2 * time.Minute
	if *followUpFlag || *postFixSteps {
		budget = 15 * time.Minute
	}
	// Up to six Jira calls per action, for a list of ten or so.
	if *assessTickets != "" {
		budget = 5 * time.Minute
	}
	// Up to six Jira calls per application, one application after another.
	if *appscanTickets != "" {
		budget = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	if *list {
		return doList(ctx, c, cfg, *listAll, *listJSON, os.Stdout, time.Now())
	}
	if *check {
		if rc := doCheck(ctx, c, cfg); rc != exitOK {
			return rc
		}
	}
	if *testTicket {
		return doTestTicket(ctx, c, cfg, *forReal)
	}
	if *postFixSteps {
		return doPostFixSteps(ctx, c, cfg, *forReal, time.Now().UTC())
	}
	if *domainsActions != "" {
		return doDomainsActions(ctx, c, cfg, *domainsActions, *forReal, time.Now(), *refOut)
	}
	if *vmscanFixes != "" {
		return doVMScanFixes(ctx, c, cfg, *vmscanFixes, *forReal, time.Now(), *refOut)
	}
	if *defenderPaths != "" {
		return doDefenderPaths(ctx, c, cfg, *defenderPaths, *forReal, time.Now(), *refOut)
	}
	if *defenderAlerts != "" {
		return doDefenderAlerts(ctx, c, cfg, *defenderAlerts, *forReal, time.Now(), *refOut)
	}
	if *assessTickets != "" {
		return doAssessTickets(ctx, c, cfg, *assessTickets, *forReal, time.Now(), *refOut)
	}
	if *appscanCloseTest != "" {
		return doAppscanCloseTest(ctx, c, cfg, *appscanCloseTest, *forReal)
	}
	if *appscanCommentProbe != "" {
		return doAppscanCommentProbe(ctx, c, cfg, *appscanTickets, *appscanTest, *appscanCommentProbe, *forReal, time.Now())
	}
	if *appscanTest != "" {
		return doAppscanTest(ctx, c, cfg, *appscanTickets, *appscanTest, *appscanReports, *forReal, time.Now())
	}
	if *appscanTickets != "" {
		return doAppscanTickets(ctx, c, cfg, *appscanTickets, *forReal, time.Now(), *refOut, *appscanReports)
	}
	// --follow-up on its own is allowed: re-checking the open tickets needs
	// the scanner and Jira, not today's findings.
	if *fromEnriched != "" || *followUpFlag {
		return doFromEnriched(ctx, c, cfg, *fromEnriched, *forReal, *approve, *followUpFlag)
	}
	return exitOK
}

// doCheck answers "would a create succeed?" without creating anything.
func doCheck(ctx context.Context, c *jira.Client, cfg config.Config) int {
	who, err := c.Myself(ctx)
	if err != nil {
		return die("credentials rejected: %s", safelog.Line(err.Error()))
	}
	// Printed because an API token carries every permission its account has.
	// "Which account is this" is the blast-radius question, and a token
	// belonging to a departed admin looks exactly like a service account
	// until you read the name.
	logf("authenticated as %s <%s> active=%v",
		safelog.Line(who.DisplayName), safelog.Line(who.Email), who.Active)

	logf("project: %s   issue type: %s",
		safelog.Line(cfg.JiraProjectKey), safelog.Line(cfg.JiraIssueType))

	if err := jira.CheckAllowed(cfg.JiraProjectKey, cfg.JiraAllowCreate); err != nil {
		// Not fatal to --check. The point of --check is to report the state,
		// and "configured to read but not write" is a state worth reporting
		// clearly rather than exiting on.
		logf("  WRITE GATE CLOSED: %s", safelog.Line(err.Error()))
	} else {
		logf("  write gate OPEN for %s", safelog.Line(cfg.JiraProjectKey))
	}

	types, err := c.IssueTypes(ctx, cfg.JiraProjectKey)
	if err != nil {
		return die("listing issue types for %s: %s",
			safelog.Line(cfg.JiraProjectKey), safelog.Line(err.Error()))
	}
	it, err := jira.ResolveIssueType(types, cfg.JiraIssueType)
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	logf("  issue type %q resolves to id %s", safelog.Line(it.Name), safelog.Line(it.ID))

	fields, err := c.CreateFields(ctx, cfg.JiraProjectKey, it.ID)
	if err != nil {
		return die("reading create fields: %s", safelog.Line(err.Error()))
	}

	var required []string
	for _, f := range fields {
		if f.Required {
			label := f.FieldID
			if f.Schema.Custom != "" {
				// A required custom field is the thing most likely to break a
				// create, and its id tells you nothing - print the name too.
				label = fmt.Sprintf("%s (%s)", f.FieldID, f.Name)
			}
			required = append(required, label)
		}
	}
	sort.Strings(required)

	logf("  create screen: %d fields, %d required", len(fields), len(required))
	if len(required) == 0 {
		logf("  NOTE: no required fields reported, including summary. Treat with")
		logf("        suspicion - verify with one --test-ticket --for-real.")
	}
	for _, r := range required {
		known := r == "project" || r == "summary" || r == "issuetype" ||
			strings.HasPrefix(r, "description")
		mark := "  "
		if !known {
			// This is the Service Management trap: a required request-type or
			// similar custom field that cti-jira does not set, so every create
			// 400s until the settings or the screen change.
			mark = "<-"
		}
		logf("    required: %-40s %s", safelog.Line(r), mark)
	}
	if len(required) > 0 {
		logf("  anything marked <- is NOT set by this command and will fail a create")
	}

	// Priority, for every project the fleet files into. Read-only, and a
	// warning at most: a ticket is filed without a priority rather than lost.
	checkPriorities(ctx, c, cfg)

	// Exercise SEARCH too, because --check is worthless if it only proves the
	// read paths that happen to be on a different API version.
	//
	// This is how /rest/api/2/search being removed was found: at the moment of
	// creating a ticket, as a 410 after the operator had already committed to
	// --for-real. A duplicate check runs before every create, so a broken
	// search breaks the whole lane - and a preflight that does not touch it is
	// a preflight that lies. The query matches nothing on purpose.
	hits, err := c.Search(ctx, jira.FindJQL(cfg.JiraProjectKey, "CVE-1900-00000"), 1)
	if err != nil {
		return die("the duplicate-detection search failed: %s", safelog.Line(err.Error()))
	}
	logf("  duplicate search works (%d matches for the test CVE)", len(hits))

	// THE REPORTER BINDING. Every lookup that decides "this ticket is the
	// fleet's" requires that the fleet's account (or a JIRA_TRUSTED_REPORTERS
	// account) filed it. A ticket it does not match is invisible to the fleet,
	// and "not found" means "file a new one", so a ticket the fleet should be
	// updating (filed by hand, or under an earlier JIRA_EMAIL) would be
	// duplicated. This lists any such open ticket before that happens.
	for _, id := range strings.Split(cfg.JiraTrustedReporters, ",") {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if ok, err := c.AccountExists(ctx, id); err != nil {
			logf("  could not check JIRA_TRUSTED_REPORTERS entry %s: %s", safelog.Line(id), safelog.Line(err.Error()))
		} else if !ok {
			logf("  FAIL JIRA_TRUSTED_REPORTERS entry %s is not a Jira account id: Jira rejects every search that names it, which stops every lane", safelog.Line(id))
			return exitFailure
		}
	}
	all, aerr := c.Search(ctx, fmt.Sprintf(`project = %q AND labels = "cti-agent" AND statusCategory != Done`, cfg.JiraProjectKey), 100)
	bound, berr := c.Search(ctx, fmt.Sprintf(`project = %q AND labels = "cti-agent" AND %s AND statusCategory != Done`,
		cfg.JiraProjectKey, jira.ReporterClause()), 100)
	switch {
	case aerr != nil || berr != nil:
		logf("  could not compare the fleet's open tickets with those its account filed")
	case len(all) > len(bound):
		in := map[string]bool{}
		for _, b := range bound {
			in[b.Key] = true
		}
		var out []string
		for _, a := range all {
			if !in[a.Key] {
				out = append(out, a.Key)
			}
		}
		logf("  WARNING %d open ticket(s) carry the cti-agent label but were not filed by this account or a trusted "+
			"reporter, so the fleet will not find them and will file new ones instead: %s. If they should stay "+
			"the fleet's, put their reporter's account id in JIRA_TRUSTED_REPORTERS.", len(out), safelog.Line(strings.Join(out, ", ")))
	default:
		logf("  every open cti-agent ticket in the project (%d) was filed by a reporter the fleet adopts", len(all))
	}

	// What the lanes will do, checked without doing it. A token's scopes cap
	// what it may do, but the account's Jira permissions decide what it can:
	// a missing one shows up here rather than as a failed run.
	perms := append([]string{}, jira.FleetPermissions...)
	if cfg.JiraAllowClose != "" {
		// Only when closing is switched on: an install that does not close
		// tickets should not fail its check for a permission it never uses.
		perms = append(perms, jira.ClosePermissions...)
	}
	have, err := c.MyPermissions(ctx, cfg.JiraProjectKey, perms)
	if err != nil {
		logf("  could not read the account's permissions: %s", safelog.Line(err.Error()))
		return exitFailure
	}
	missing := 0
	for _, p := range perms {
		mark := "ok"
		if !have[p] {
			mark, missing = "MISSING", missing+1
		}
		logf("    permission %-20s %s", p, mark)
	}
	if missing > 0 {
		logf("  %d permission(s) MISSING - see RUNBOOK (Jira service account)", missing)
		return exitFailure
	}
	return exitOK
}

// testFinding is obviously synthetic. A test ticket that looks like a real
// finding is one somebody acts on.
// testCVE is the deliberately impossible CVE the setup test ticket carries.
// The follow-up recognises it by name: Qualys can never map it, and a test
// ticket left open would otherwise be reported as unanswerable every morning.
const testCVE = "CVE-1900-00000"

// testLabels marks a test ticket WITHOUT the cti-agent label the follow-up
// selects on, so it is never mistaken for one of the fleet's real tickets, and
// without the label that puts a ticket in the help desk's remediation queue.
func testLabels(f jira.Finding) []string {
	out := []string{"cti-agent-test"}
	for _, l := range jira.Labels(f) {
		if l != "cti-agent" && l != jira.RemediationLabel {
			out = append(out, l)
		}
	}
	return out
}

func testFinding(now time.Time) jira.Finding {
	return jira.Finding{
		CVE:      testCVE,
		Title:    "CTI AGENT TEST TICKET - not a real vulnerability, please close",
		QIDs:     []string{"999999"},
		Hosts:    []string{"test-host-1.invalid", "test-host-2.invalid"},
		KEV:      false,
		Severity: 1,
		CVSS:     "0.0",
		QQL:      `vulnerabilities.vulnerability.qid:999999`,
		// A deliberately absurd CVE year and .invalid hostnames, which RFC
		// 2606 reserves precisely so they cannot resolve to anything real.
		FirstSeen: now,
	}
}

func doTestTicket(ctx context.Context, c *jira.Client, cfg config.Config, forReal bool) int {
	now := time.Now().UTC()
	f := testFinding(now)
	csvName := jira.CSVName(f.CVE, now)

	summary := jira.Summary(f, now)
	desc := jira.Description(f, now, csvName)
	tier, _ := jira.CVETier(f)
	csvBody, err := jira.HostCSV(f)
	if err != nil {
		return die("building the host CSV: %s", safelog.Line(err.Error()))
	}

	if !forReal {
		// stdout, as a single JSON object, so this is greppable and diffable
		// and so a future runner can parse the same shape.
		out, _ := json.MarshalIndent(map[string]any{
			"mode":        "dry-run",
			"created":     false,
			"project":     cfg.JiraProjectKey,
			"issue_type":  cfg.JiraIssueType,
			"priority":    prio.Name(tier),
			"summary":     summary,
			"labels":      testLabels(f),
			"find_jql":    jira.FindJQL(cfg.JiraProjectKey, f.CVE),
			"attachment":  csvName,
			"description": desc,
			"csv":         string(csvBody),
		}, "", "  ")
		fmt.Println(string(out))
		logf("DRY RUN - nothing created. Add --for-real to file it.")
		return exitOK
	}

	if err := jira.CheckAllowed(cfg.JiraProjectKey, cfg.JiraAllowCreate); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}

	// Duplicate check before create, even for a test ticket - partly to
	// exercise the path that matters most in production, and partly because
	// running --for-real twice should not leave two test tickets behind.
	existing, err := c.Search(ctx, jira.FindJQL(cfg.JiraProjectKey, f.CVE), 5)
	if err != nil {
		return die("searching for an existing ticket: %s", safelog.Line(err.Error()))
	}
	if len(existing) > 0 {
		_, _, rc := updateExisting(ctx, c, existing[0], f, csvBody, now)
		return rc
	}

	res, err := c.CreateIssue(ctx, jira.IssueRequest{
		ProjectKey:  cfg.JiraProjectKey,
		IssueType:   cfg.JiraIssueType,
		Summary:     summary,
		Description: desc,
		Labels:      testLabels(f),
		Priority:    prio.Name(tier),
	})
	if err != nil {
		return die("creating the ticket: %s", safelog.Line(err.Error()))
	}
	logf("created %s - %s", res.Key, c.BrowseURL(res.Key))
	logPriority(res)

	// The attachment is reported separately rather than failing the run. The
	// ticket exists either way, and "the ticket was filed but the CSV did
	// not attach" is a different problem from "no ticket was filed" - running
	// this again would file a second ticket to fix the first one's upload.
	attached := true
	if err := c.Attach(ctx, res.Key, csvName, csvBody); err != nil {
		attached = false
		logf("WARNING: ticket %s was created but the CSV did not attach: %s",
			res.Key, safelog.Line(err.Error()))
		logf("         the ticket is fine; the attachment path needs fixing")
	} else {
		logf("attached %s", csvName)
	}

	// Write the exposure state AFTER the ticket exists. A state record for a
	// ticket that was never created would make the next run think it had
	// already reported hosts nobody has seen.
	st := jira.StateFrom(f, res.Key, now)
	st.LastReportedAt = now // the description and CSV are the first report
	st.Summary = summary    // the title the fleet wrote, so a person's rename is left alone
	if err := c.SetProperty(ctx, res.Key, jira.PropertyKey, st); err != nil {
		// Not fatal. The ticket is filed and that was the point; a missing
		// state record costs one skipped drift comparison next run, which
		// then rewrites it.
		logf("WARNING: could not record exposure state on %s: %s",
			res.Key, safelog.Line(err.Error()))
	}

	out, _ := json.Marshal(map[string]any{
		"mode": "for-real", "created": true,
		"key": res.Key, "url": c.BrowseURL(res.Key),
		"attached": attached, "attachment": csvName,
		"hosts": f.Count(), "hosts_hash": st.HostsHash,
	})
	fmt.Println(string(out))

	logf("NOW CHECK, BY HAND: does %s appear in the queue your team works from?", res.Key)
	logf("A Service Management project can accept an issue over the plain API")
	logf("and leave it out of the agent queues, which is invisible from here.")
	return exitOK
}

// updateExisting is what happens on every run after the first: the ticket is
// already there, and the question is whether anything changed enough to say.
//
// The old behaviour was to print "already exists" and stop, which meant a CVE
// spreading from 441 hosts to 500 looked exactly like one that had not moved.
// A ticket that snapshots a single morning and never updates is worse than no
// ticket, because it looks current.
//
// It returns the ticket key, what it did in words (for the digest's FLEET
// TICKETS section, "" when it failed), and the exit status.
func updateExisting(ctx context.Context, c *jira.Client, issue jira.Issue,
	f jira.Finding, csvBody []byte, now time.Time) (key, outcome string, rc int) {

	key = issue.Key
	logf("ticket for %s already exists: %s (%s)", f.CVE, key, c.BrowseURL(key))

	// Decided by planUpdate, the same function a dry run prints - so what a
	// preview says and what a real run does cannot drift apart.
	prev, found := storedState(ctx, c, key, f.CVE)
	plan := planUpdate(issue, prev, f, now)
	outcome = pastTense(plan.describe(f))

	// Priority is decided apart from the comment plan: a CVE that goes onto
	// KEV, or is rescored, is worth a raise even on a run with nothing else
	// to say. The caller has checked the write gate.
	tier, why := jira.CVETier(f)
	if r := raiseIfDue(ctx, c, prio, issue, tier, why, true); r != "" {
		defer func() {
			if outcome != "" {
				outcome += "; " + r
			}
		}()
	}

	switch plan.kind {
	case planClosedNoted:
		logf("closed, still detected on %d host(s) - already noted on %s, saying nothing",
			f.Count(), plan.notedAt.Format("2006-01-02"))
		emit(map[string]any{"mode": "for-real", "created": false,
			"reason": "closed-but-detected-already-noted", "key": key})
		return key, outcome, exitOK

	case planClosedComment:
		if err := c.AddComment(ctx, key, jira.ClosedButDetectedComment(f, now)); err != nil {
			return key, "", die("commenting on %s: %s", key, safelog.Line(err.Error()))
		}
		st := jira.StateFrom(f, key, now)
		st.ClosedButDetectedAt = now
		// The note names the current count, so it is a report; the host-change
		// clock is left where it was.
		if found {
			st.LastReportedAt = prev.LastReportedAt
			st.Summary, st.ProductSource = prev.Summary, prev.ProductSource
		}
		if err := c.SetProperty(ctx, key, jira.PropertyKey, st); err != nil {
			logf("WARNING: could not record state on %s: %s", key, safelog.Line(err.Error()))
		}
		logf("closed ticket still has detections - noted once, not reopened")
		emit(map[string]any{"mode": "for-real", "created": false,
			"reason": "closed-but-detected", "key": key, "commented": true})
		return key, outcome, exitOK
	}

	d := plan.drift
	if plan.kind == planRecordOnly {
		// THE STORED SET IS WHAT IT WAS LAST TOLD, so a run that tells it
		// nothing leaves it alone. This used to write today's set every run,
		// and that was the noise: a host one scan missed fell out of the
		// stored set, and when the next scan saw it again it was announced as
		// newly affected. On a ticket with hundreds of hosts that is most
		// mornings. Only a first look writes - it has nothing to compare to.
		switch {
		case d.FirstLook:
			if err := c.SetProperty(ctx, key, jira.PropertyKey, jira.StateFrom(f, key, now)); err != nil {
				logf("WARNING: could not record state on %s: %s", key, safelog.Line(err.Error()))
			}
		case d.Rescoped:
			// The one record-only case that rewrites the stored set: the old
			// one was counted on other hosts and can never be compared again.
			if err := c.SetProperty(ctx, key, jira.PropertyKey, jira.RebaseState(*prev, f, key, now)); err != nil {
				logf("WARNING: could not re-base state on %s: %s", key, safelog.Line(err.Error()))
			}
		case d.StartClock:
			// The stored list stays as it is; only the clock starts.
			st := *prev
			st.LastReportedAt = now
			if err := c.SetProperty(ctx, key, jira.PropertyKey, st); err != nil {
				logf("WARNING: could not start the weekly clock on %s: %s", key, safelog.Line(err.Error()))
			}
		}
		switch {
		case d.FirstLook:
			logf("no stored state - recorded %d host(s), no comment (this is not a discovery)",
				f.Count())
		case d.Rescoped:
			logf("host scope changed on %s (now %s), no hosts before or after - re-based, no comment",
				key, scopeWords(f.Scope))
		case d.Held:
			logf("%d host(s) not yet reported on %s - held for the weekly comment, due %s",
				len(d.NewHosts), key, d.NextReportAt.Format("2006-01-02"))
		default:
			logf("no material change since the last report (%d -> %d hosts) - no comment",
				d.CountBefore, d.CountAfter)
		}
		emit(map[string]any{"mode": "for-real", "created": false,
			"reason": "no-material-change", "key": key,
			"hosts": f.Count(), "commented": false})
		return key, outcome, exitOK
	}

	csvName := jira.CSVName(f.CVE, now)
	if err := c.AddComment(ctx, key, jira.DriftComment(d, f, csvName, now)); err != nil {
		return key, "", die("commenting on %s: %s", key, safelog.Line(err.Error()))
	}
	logf("commented on %s: %d -> %d hosts, +%d new, +%d new QID(s)",
		key, d.CountBefore, d.CountAfter, len(d.NewHosts), len(d.NewQIDs))

	attached := true
	// len(Hosts), not Count(): this asks "is there a CSV worth uploading",
	// and a truncated scan can report a nonzero count with no names.
	if len(f.Hosts) > 0 {
		if err := c.Attach(ctx, key, csvName, csvBody); err != nil {
			attached = false
			logf("WARNING: comment posted but the CSV did not attach: %s",
				safelog.Line(err.Error()))
		}
	}

	// The title follows the comment: the product on our hosts and today's
	// count, or IT reads a three-day-old title over the comment (CR-26125).
	st := jira.StateFrom(f, key, now)
	if found {
		st.Summary, st.ProductSource = prev.Summary, prev.ProductSource
	}
	if title, why := jira.Retitle(issue.Fields.Summary, prev, f); title != "" {
		if err := c.SetSummary(ctx, key, title); err != nil {
			logf("WARNING: commented on %s but could not retitle it: %s", key, safelog.Line(err.Error()))
		} else {
			logf("retitled %s: %s", key, safelog.Line(title))
			outcome += "; retitled"
			st.Summary, st.ProductSource = title, f.ProductSource
		}
	} else {
		logf("title of %s left as it is: %s", key, why)
	}

	// State last. If this fails the comment has still gone out, and the next
	// run re-reports the same drift - noisy, but never silent. The opposite
	// ordering would record hosts as reported that nobody was told about.
	st.LastReportedAt = now
	if found {
		st.ClosedButDetectedAt = prev.ClosedButDetectedAt
	}
	if err := c.SetProperty(ctx, key, jira.PropertyKey, st); err != nil {
		logf("WARNING: could not record state on %s - the next run will "+
			"repeat this comment: %s", key, safelog.Line(err.Error()))
	}

	emit(map[string]any{"mode": "for-real", "created": false,
		"reason": "updated", "key": key, "url": c.BrowseURL(key),
		"commented": true, "attached": attached,
		"hosts_before": d.CountBefore, "hosts_after": d.CountAfter,
		"new_hosts": len(d.NewHosts), "new_qids": len(d.NewQIDs),
		"resolved": d.Resolved,
	})
	if !attached {
		outcome += " (the host CSV did not attach)"
	}
	return key, outcome, exitOK
}

func emit(v map[string]any) {
	out, _ := json.Marshal(v)
	fmt.Println(string(out))
}

// doFromEnriched is the production path: file and update tickets for the KEV
// and Sev5 findings in the digest's own output.
//
// Ordering inside run-digest matters and is deliberate - this runs AFTER
// enrich and BEFORE brief, so the ticket keys exist by the time the email is
// rendered. The consequence is that this lane sits between the fleet and its
// daily security email, so every failure path below returns exitOK. A Jira
// outage must cost tickets, never the digest.
func doFromEnriched(ctx context.Context, c *jira.Client, cfg config.Config,
	path string, forReal, approve, withFollowUp bool) int {

	now := time.Now().UTC()

	// TODAY'S FINDINGS ARE OPTIONAL TO THE FOLLOW-UP. This used to return here
	// on a missing or unreadable enriched file, which also skipped the
	// follow-up - and the only line in the log said "no tickets this run",
	// which reads as "nothing to do" rather than "the open tickets were not
	// checked". The follow-up starts from Jira, so it runs either way.
	var ef enrichedFile
	if path != "" {
		loaded, err := loadEnriched(path)
		if err != nil {
			logf("WARNING: %s - nothing filed from today's findings", safelog.Line(err.Error()))
		} else {
			ef = loaded
		}
	}

	// The scanner is NOT optional: without it there is nothing to compare a
	// ticket with. Say exactly what did not happen.
	fill, err := scannerFor(ctx, cfg)
	if err != nil {
		skipped := "no tickets filed"
		if withFollowUp {
			skipped += " and NO OPEN TICKET RE-CHECKED"
		}
		logf("WARNING: CVE lookup unavailable (%s) - %s this run. "+
			"For Qualys: the KB cache is at %s; a relative QUALYS_KB_CACHE resolves against "+
			"the directory the command was run from, so set it to an absolute path in "+fleetenv.CoreFile()+". "+
			"For anything else, check LOOKUP_PROVIDER",
			safelog.Line(err.Error()), skipped, safelog.Line(cfg.QualysKBCachePath))
		// The digest still lists every fleet ticket - the spreadsheet and
		// lock-down tickets need no scanner at all - marked listed-only so
		// it does not claim a re-check. Only where a real run would have
		// written the map: a dry run must not touch it.
		// Never over a map already written today: a second run with a broken
		// scanner would replace that run's re-check results (and its held
		// list) with a bare listing.
		_, statErr := os.Stat(TicketMapPath(path))
		if withFollowUp && forReal && path != "" && errors.Is(statErr, fs.ErrNotExist) {
			tm := TicketMap{Generated: now.Format(time.RFC3339), ListedOnly: true,
				Tickets: followUp(ctx, c, cfg, nil, nil, now, false)}
			if err := writeTicketMap(TicketMapPath(path), tm); err != nil {
				logf("WARNING: %s - the digest will render without ticket keys", safelog.Line(err.Error()))
			} else {
				logf("listed %d fleet ticket(s) for the digest without a re-check", len(tm.Tickets))
			}
		}
		return exitOK
	}

	findings := selectForTicketing(ctx, ef.Findings, fill,
		func(format string, a ...any) { logf("WARNING: "+format, a...) })

	logf("%d of %d findings qualify for a ticket (KEV, Sev5 or CVSS 9.0+, and present)",
		len(findings), len(ef.Findings))

	tm := TicketMap{Generated: now.Format(time.RFC3339), Tickets: map[string]TicketRef{}}

	done := map[string]bool{}
	for _, f := range findings {
		done[strings.ToUpper(strings.TrimSpace(f.CVE))] = true
		ref, err := fileOrUpdate(ctx, c, cfg, f, now, forReal, approve)
		if err != nil {
			// One bad ticket must not stop the rest, and must not stop the
			// digest. Named, counted, carried on.
			logf("WARNING: %s: %s", f.CVE, safelog.Line(err.Error()))
			tm.Failed = append(tm.Failed, f.CVE)
			continue
		}
		if ref.Held {
			tm.Held = append(tm.Held, HeldCVE{CVE: ref.CVE, Hosts: ref.Hosts, Title: ref.Summary})
			continue
		}
		if ref.Key != "" {
			tm.Tickets[f.CVE] = ref
			// Close the loop back to the findings table, so the orchestrator
			// stops reporting a ticketed CVE as un-actioned. Only on a real
			// run: a dry run must not write to the database either.
			if forReal {
				recordRemediationNote(f.CVE, RemediationNote(ref, now),
					func(format string, a ...any) { logf("WARNING: "+format, a...) })
			}
		}
	}

	// After the morning path, so a CVE in today's mail is compared once, by
	// that path, with the digest's own numbers.
	//
	// THIS CALL WAS MISSING from the commit that introduced the follow-up.
	// The flag parsed, the parameter arrived, Go accepts an unused parameter,
	// and the unit tests called followUp() directly - so everything passed
	// while `cti-jira --follow-up` did nothing at all. The operator's dry run
	// on four open tickets was the first thing to notice. See
	// TestTheFollowUpFlagReachesTheFollowUp.
	rc := exitOK
	if withFollowUp {
		// Every fleet ticket, not just today's: the digest links a finding to
		// its ticket whenever both appear. Today's references win - they were
		// just filed or updated and carry the freshest status.
		for cve, ref := range followUp(ctx, c, cfg, fill, done, now, forReal) {
			if _, ok := tm.Tickets[cve]; !ok {
				tm.Tickets[cve] = ref
			}
		}
		if followUpRefusal != "" {
			rc = exitScope // after the map is written: the digest still goes out
		}
	}

	if path == "" {
		// A follow-up on its own has no digest to write a ticket map for.
		return rc
	}
	out := TicketMapPath(path)

	// A DRY RUN MUST NOT TOUCH THE MAP.
	//
	// It used to write it unconditionally, so a dry run after a real one
	// replaced a map full of ticket keys with an empty one - and the digest,
	// which reads that file, would then render with no tickets at all. A
	// preview that destroys the thing it is previewing is worse than no
	// preview: the damage is silent and shows up in an email.
	if !forReal {
		logf("DRY RUN - %s left untouched", out)
		return rc
	}

	if err := writeTicketMap(out, tm); err != nil {
		logf("WARNING: %s - the digest will render without ticket keys",
			safelog.Line(err.Error()))
		return rc
	}
	logf("wrote %d ticket reference(s) to %s", len(tm.Tickets), out)
	return rc
}

// scannerFor builds the CVE lookup that ticketing and the follow-up use.
//
// A variable so a test can drive doFromEnriched end to end - flag, wiring,
// follow-up - without Qualys. The follow-up shipped once with its call
// missing from doFromEnriched while every test passed, because the tests
// called followUp() directly; the only way to catch that is to test through
// the entry point the operator runs.
var scannerFor = func(ctx context.Context, cfg config.Config) (hostFiller, error) {
	p, err := providers.Prepare(ctx, cfg)
	if err != nil {
		return nil, err
	}
	// Tickets carry what the scanner saw on each host, and how it says to fix
	// each detected QID. Only this lane asks for either.
	if e, ok := p.(interface{ EnableEvidence() }); ok {
		e.EnableEvidence()
	}
	ff, _ := p.(vulnlookup.FixFetcher)
	return withFixes(p.LookupCVE, ff), nil
}

// withFixes adds the scanner's fix record for each detected ID to a lookup.
//
// Each ID is fetched once per run, whatever number of tickets carry it. A
// failed fetch costs the fix steps, never the lookup: the ticket says the fix
// records could not be read, and the host list and counts are as before.
func withFixes(look hostFiller, ff vulnlookup.FixFetcher) hostFiller {
	if ff == nil {
		return look
	}
	cache := map[string]vulnlookup.Fix{}
	tried := map[string]bool{}
	return func(ctx context.Context, cve string) (vulnlookup.Result, error) {
		res, err := look(ctx, cve)
		if err != nil || len(res.DetectedIDs) == 0 {
			return res, err
		}
		var want []string
		for _, id := range res.DetectedIDs {
			if !tried[id] {
				tried[id] = true
				want = append(want, id)
			}
		}
		if len(want) > 0 {
			got, ferr := ff.Fixes(ctx, want)
			if ferr != nil {
				logf("WARNING: %s: fix steps unavailable for some QIDs: %s",
					cve, safelog.Line(ferr.Error()))
			}
			for id, f := range got {
				cache[id] = f
			}
		}
		for _, id := range res.DetectedIDs {
			if f, ok := cache[id]; ok {
				if res.Fixes == nil {
					res.Fixes = map[string]vulnlookup.Fix{}
				}
				res.Fixes[id] = f
			}
		}
		return res, nil
	}
}

// fileOrUpdate creates a ticket, or updates the one that already exists.
func fileOrUpdate(ctx context.Context, c *jira.Client, cfg config.Config,
	f jira.Finding, now time.Time, forReal, approve bool) (TicketRef, error) {

	existing, err := c.Search(ctx, jira.FindJQL(cfg.JiraProjectKey, f.CVE), 5)
	if err != nil {
		return TicketRef{}, fmt.Errorf("searching for an existing ticket: %w", err)
	}

	csvBody, err := jira.HostCSV(f)
	if err != nil {
		return TicketRef{}, fmt.Errorf("building the host CSV: %w", err)
	}

	if len(existing) > 0 {
		issue := existing[0]
		// The write gate covers comments and attachments as well as new
		// tickets. Before 1.3 only CreateIssue checked it, so an empty
		// JIRA_ALLOW_CREATE - "do not write to Jira" - still let every run
		// comment on and attach CSVs to the tickets that already existed.
		ref := refFor(c, issue, f.CVE)
		ref.Checked, ref.Hosts = true, f.Count()
		if forReal {
			if err := jira.CheckAllowed(cfg.JiraProjectKey, cfg.JiraAllowCreate); err != nil {
				logf("WRITE GATE CLOSED - %s left unchanged: %s",
					issue.Key, safelog.Line(err.Error()))
				ref.Outcome = "not updated: the Jira write gate is closed (JIRA_ALLOW_CREATE)"
				return ref, nil
			}
		}
		if !forReal {
			ref.Outcome = previewUpdate(ctx, c, issue, f, now)
			logf("DRY RUN %s: %s: %s", f.CVE, issue.Key, ref.Outcome)
			return ref, nil
		}
		key, outcome, rc := updateExisting(ctx, c, issue, f, csvBody, now)
		if rc != exitOK {
			return TicketRef{}, fmt.Errorf("updating %s", key)
		}
		ref.Outcome = outcome
		return ref, nil
	}

	// A non-KEV Sev5 below CVSS 9.0 is the fleet's own judgement rather than
	// an external measure, so it waits for a person - unless a person said so.
	//
	// --approve is the person saying so, and it is a FLAG rather than a
	// config setting on purpose: the scheduled run in run-digest does not
	// pass it, so the automatic path only ever files KEV, CVSS 9.0+ and QDS 91+. Putting
	// this in a settings file would make "the fleet decided to file this" a thing
	// that happens at 10:00 with nobody watching.
	if jira.NeedsApproval(f) && !approve {
		logf("%s is Sev5 but not on KEV, not CVSS 9.0+ and not QDS 91+ - held for approval "+
			"(re-run with --approve to file it)", f.CVE)
		return TicketRef{Held: true, CVE: f.CVE, Hosts: f.Count(), Summary: f.Title}, nil
	}

	if !forReal {
		tier, why := jira.CVETier(f)
		logf("DRY RUN %s: would file a new ticket (%d hosts, %d QIDs, priority %s - tier %s: %s)",
			f.CVE, f.Count(), len(f.QIDs), priorityWords(tier), tier, why)
		return TicketRef{}, nil
	}

	if err := jira.CheckAllowed(cfg.JiraProjectKey, cfg.JiraAllowCreate); err != nil {
		return TicketRef{}, err
	}

	csvName := jira.CSVName(f.CVE, now)
	summary := jira.Summary(f, now)
	tier, why := jira.CVETier(f)
	res, err := c.CreateIssue(ctx, jira.IssueRequest{
		ProjectKey:  cfg.JiraProjectKey,
		IssueType:   cfg.JiraIssueType,
		Summary:     summary,
		Description: jira.Description(f, now, csvName),
		Labels:      jira.Labels(f),
		Priority:    prio.Name(tier),
	})
	if err != nil {
		return TicketRef{}, fmt.Errorf("creating the ticket: %w", err)
	}
	logf("filed %s for %s (%d hosts, priority tier %s: %s) - %s", res.Key, f.CVE, f.Count(),
		tier, why, c.BrowseURL(res.Key))
	logPriority(res)

	if len(f.Hosts) > 0 {
		if err := c.Attach(ctx, res.Key, csvName, csvBody); err != nil {
			logf("WARNING: %s was created but the CSV did not attach: %s",
				res.Key, safelog.Line(err.Error()))
		}
	}
	st := jira.StateFrom(f, res.Key, now)
	st.LastReportedAt = now // the description and CSV are the first report
	st.Summary = summary
	if f.HasFixSteps() {
		st.FixStepsAt = now // so --post-fix-steps leaves it alone
	}
	if err := c.SetProperty(ctx, res.Key, jira.PropertyKey, st); err != nil {
		logf("WARNING: could not record exposure state on %s: %s",
			res.Key, safelog.Line(err.Error()))
	}
	return TicketRef{Key: res.Key, URL: c.BrowseURL(res.Key), Created: true,
		CVE: f.CVE, Summary: jira.Summary(f, now), Checked: true, Hosts: f.Count(),
		Outcome: "filed today"}, nil
}
