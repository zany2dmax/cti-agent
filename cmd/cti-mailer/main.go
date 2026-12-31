// Command cti-mailer is the fleet's single outbound mail channel.
//
// A port of the old lanes/mailer.py, flag for flag and output for output, so
// the runners that called it did not have to change. The Python mailer was
// retired after 1.7.2; this is the fleet's only mailer.
//
//	cti-mailer --html digest.html                            # -> DIGEST_TO
//	cti-mailer --html d.html --text d.txt --subject "..."
//	cti-mailer --to-operator --subject "Approve?" --message "..." --board-id q17
//	cti-mailer --html d.html --cc a@example.com,b@example.com
//	cti-mailer --html d.html --dry-run                       # render + validate only
//	cti-mailer --check                                       # verify token + roles
//	cti-mailer --lane owner --app-id 123 --app-name "App" --html m.html --attach r.html
//	                                                         # one app's report to its owners
//
// # WHY THIS IS GO NOW
//
// This is the only component that sends mail, and it holds the VM_ALLOW_TO
// recipient gate - the control that decides who receives a document naming
// exploitable machines. It was the most security-relevant code in the
// repository sitting outside gosec and govulncheck, for no better reason than
// that it started in Python. It needs no SQLite, which is the only thing
// keeping the other lanes there.
//
// The behaviour is deliberately identical. A port that also improves things
// cannot be verified by diffing old against new output, and this is the one
// component where a subtle change is discovered by somebody NOT receiving a
// security finding.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/appscan"
	"github.com/zany2dmax/cti-agent/internal/cli"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/graph"
	"github.com/zany2dmax/cti-agent/internal/layout"
	"github.com/zany2dmax/cti-agent/internal/mailer"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/version"
)

const (
	exitOK      = 0
	exitFailure = 1
	// exitOff is --armed's "the lane is not configured": not a failure.
	exitOff = 3

	// maxInlineAttachment matches what mailer.py enforced. Graph accepts more
	// via an upload session, which this does not implement: an attachment
	// that large is a different feature, not a bigger number.
	maxInlineAttachment = 3_000_000
)

// logf writes the operator-facing line. stderr, so stdout stays a clean JSON
// document for the runners that parse it.
// logOut is where logf writes; a test swaps it to read the --check report.
var logOut io.Writer = os.Stderr

func logf(format string, a ...any) {
	_, _ = fmt.Fprintf(logOut, "[mailer] "+format+"\n", a...)
}

func die(format string, a ...any) int {
	logf("ERROR: "+format, a...)
	return exitFailure
}

// repeatable collects a flag that may appear more than once, like --attach.
type repeatable []string

func (r *repeatable) String() string     { return strings.Join(*r, ",") }
func (r *repeatable) Set(v string) error { *r = append(*r, v); return nil }

func main() { os.Exit(run()) }

func run() int {
	var attach repeatable
	htmlPath := flag.String("html", "", "rendered digest to send")
	message := flag.String("message", "",
		"short plain-text body, wrapped in minimal HTML - for escalations, not digests")
	textPath := flag.String("text", "",
		"plain-text alternative. Accepted and logged; Graph sends one body, so "+
			"this is not transmitted. Kept because the runners pass it")
	subject := flag.String("subject", "", "subject line")
	to := flag.String("to", "", "comma-separated; defaults to DIGEST_TO")
	lane := flag.String("lane", "",
		"send as a named lane (e.g. was): uses <LANE>_TO and <LANE>_ALLOW_TO, "+
			"and refuses if either is unset rather than falling back to the digest "+
			"audience")
	appID := flag.String("app-id", "",
		"with --lane owner: the scanner's web app id whose app-owners.txt line names the recipients")
	armed := flag.Bool("armed", false,
		"with --lane owner: exit 0 if the lane has a domain allowlist (owners.db, or "+
			"OWNER_ALLOW_DOMAINS without one), 3 if not, 1 if the owners cannot be read; send nothing")
	appName := flag.String("app-name", "",
		"with --lane owner: the application's name, for an app-owners.txt line keyed by name")
	cc := flag.String("cc", "",
		"comma-separated; defaults to DIGEST_CC. Subject to the same "+
			"VM_ALLOW_TO gate as --to")
	toOperator := flag.Bool("to-operator", false,
		"send to FLEET_OPERATOR_EMAIL. Pre-approved: telling the operator "+
			"something is not an outward-facing send.")
	toDev := flag.Bool("to-dev", false,
		"send ONLY to FLEET_DEV_EMAIL, never CC'd, subject prefixed [DEV TEST]: "+
			"for previewing a report in a real mail client during development")
	fromMailbox := flag.String("from-mailbox", "", "sending mailbox; defaults to GRAPH_MAILBOX")
	boardID := flag.String("board-id", "",
		"board line id, so your reply can be matched back to the question")
	dryRun := flag.Bool("dry-run", false, "render and validate, send nothing")
	forReal := flag.Bool("for-real", false, "send the message")
	requireApproval := flag.Bool("require-approval", false,
		"refuse unless --approve is also passed (off-cycle sends)")
	approve := flag.Bool("approve", false,
		"the operator approved this specific off-cycle send")
	saveToSent := flag.String("save-to-sent", "true", "keep a copy in Sent Items")
	check := flag.Bool("check", false, "verify configuration, token and granted roles")
	requestIDOut := flag.String("request-id-out", "",
		"after a real send, write Graph's request-id to this file (run-digest records it with the send)")
	flag.Var(&attach, "attach", "file to attach (repeatable, keep under ~3MB total)")
	flag.Parse()
	// --check and --armed only read; anything else sends, so it has to be told
	// how. --armed was missed when this rule came in, and run-appowners asks it
	// before every real or dry run, so the owner lane could not start except
	// with --to-dev (which skips the question).
	if !*check && !*armed {
		if _, msg := cli.Resolve("cti-mailer", *dryRun, *forReal, *toDev, true, cli.Words{
			DryRun: "render and validate, send nothing", ForReal: "send the message"}); msg != "" {
			fmt.Fprintln(os.Stderr, msg)
			return 2
		}
	}

	// The settings files (FLEET_ENV_FILES), so a run by hand or by cron gets
	// the same settings systemd gives it. Existing environment always wins.
	fleetenv.Load()

	mailbox := *fromMailbox
	if mailbox == "" {
		mailbox = os.Getenv("GRAPH_MAILBOX")
	}

	if *check {
		// Report every missing setting at once. Dying on the first turns
		// first-time configuration into a series of one-line errors, each
		// needing another run to reveal the next.
		return preflight(mailbox)
	}

	if *armed {
		if !strings.EqualFold(strings.TrimSpace(*lane), "owner") {
			return die("--armed is for --lane owner")
		}
		return ownerArmed()
	}

	if mailbox == "" {
		return die("GRAPH_MAILBOX is not set in %s - set it there, or pass "+
			"--from-mailbox", safelog.Line(fleetenv.CoreFile()))
	}
	if (*htmlPath != "") == (*message != "") {
		return die("pass exactly one of --html (a rendered digest) or --message " +
			"(a short escalation)")
	}
	if *htmlPath != "" {
		if _, err := os.Stat(*htmlPath); err != nil {
			return die("%s does not exist", safelog.Line(*htmlPath))
		}
	}
	if *textPath != "" {
		// Named so the operator is not left wondering why it had no effect.
		logf("note   : --text is recorded but not transmitted; Graph sends one body")
	}

	operator := strings.TrimSpace(os.Getenv("FLEET_OPERATOR_EMAIL"))

	// The digest allowlist, under its current name or the one before 1.3.1.
	// Two names set to two lists is refused for every send that consults an
	// allowlist, lane sends included (lane lists can reference it): a control
	// whose value depends on which line wins is not a control. An escalation
	// to the operator consults none, so the alert path stays open.
	vmAllow, allowNote, allowErr := mailer.VMAllow(os.LookupEnv)
	if allowErr != nil && (!*toOperator || *lane != "") {
		return die("%s", safelog.Line(allowErr.Error()))
	}
	if allowNote != "" {
		logf("note   : %s", safelog.Line(allowNote))
	}
	var err error

	var recipients, copies, refused []string
	if *toDev && *lane != "" {
		return die("--to-dev cannot be combined with --lane: a test send goes to FLEET_DEV_EMAIL only")
	}
	if strings.EqualFold(strings.TrimSpace(*lane), "owner") {
		// One application's report to the people on its app-owners.txt line,
		// many of them outside the company. Recipients come from that file
		// and OWNER_ALLOW_DOMAINS only - see internal/mailer/owner.go.
		if *to != "" || *cc != "" {
			return die("--lane owner takes no --to or --cc: the recipients are the application's " +
				"owner and watchers in owners.db (or app-owners.txt), and nothing else")
		}
		if strings.TrimSpace(*appID) == "" && strings.TrimSpace(*appName) == "" {
			return die("--lane owner needs --app-id (or --app-name) to find the application's owners")
		}
		// The source's problems are logged by the planning step; repeated
		// here they would be the same lines once per application. Only a
		// failed lookup shows them, since one of them may be the reason.
		owners, src, oprobs, oerr := appscan.LoadConfiguredOwners()
		if oerr != nil {
			return die("owners unreadable, nothing sent: %s", safelog.Line(oerr.Error()))
		}
		w, ok := owners.For(strings.TrimSpace(*appID), *appName)
		if !ok {
			for _, p := range oprobs {
				logf("owners : %s", safelog.Line(p))
			}
			return die("no entry for this application in %s, so there is nobody to send its report to",
				safelog.Line(src.Name()))
		}
		allow, allowName := ownerAllowlist(owners)
		recipients, copies, refused, err = mailer.OwnerAudience(w.Email, w.Watchers, allow, allowName)
		if err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
		for _, r := range refused {
			logf("REFUSED: %s (%s, %s) is not at a domain in %s - not sent to them",
				safelog.Line(r), safelog.Line(w.App), safelog.Line(src.Name()), allowName)
		}
		// The security team, copied on every owner email (WAS_OWNER_CC).
		var teamRefused []string
		copies, teamRefused = mailer.OwnerTeamCc(recipients, copies, os.Getenv(mailer.OwnerCcVar), allow)
		for _, r := range teamRefused {
			logf("REFUSED: %s (%s) is not at a domain in %s - not copied",
				safelog.Line(r), mailer.OwnerCcVar, allowName)
		}
		refused = append(refused, teamRefused...)
	} else if *lane != "" {
		// A lane send uses its OWN recipient list and its OWN allowlist, and
		// refuses if either is unset.
		//
		// It does NOT fall through to DIGEST_TO / VM_ALLOW_TO the way the
		// default path does. That fallback is what makes a second audience
		// dangerous: an unset WAS_ALLOW_TO would deliver the
		// application-security report - which names which applications have
		// open Urgent findings and which are scanned without authentication -
		// to the infrastructure distribution list, as a successful send.
		//
		// No CC. A lane has one audience; a second list to get wrong is a
		// second way to reach people nobody chose.
		prefix := strings.ToUpper(strings.TrimSpace(*lane))
		// A recipient list may reference another list, VMSCAN_TO=$VM_ALLOW_TO,
		// so a lane for the same people does not carry a copy that can drift.
		toRaw, err := mailer.ExpandTo(prefix+"_TO", pick(*to, os.Getenv(prefix+"_TO")),
			mailer.AllowLookup(os.LookupEnv, vmAllow))
		if err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
		l := mailer.Lane{
			Name:     strings.ToLower(prefix),
			ToVar:    prefix + "_TO",
			AllowVar: prefix + "_ALLOW_TO",
			To:       toRaw,
			Allow:    os.Getenv(prefix + "_ALLOW_TO"),
			Operator: operator,
			Lookup:   mailer.AllowLookup(os.LookupEnv, vmAllow),
		}
		got, err := l.Resolve(*approve)
		if err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
		recipients = got

		// Advisory, not fatal. Two lanes legitimately share people, but a
		// list that is ENTIRELY another lane's is the signature of one copied
		// and never edited.
		if note := l.CrossCheck("vm", os.Getenv("DIGEST_TO")); note != "" {
			logf("note   : %s", safelog.Line(note))
		}
	} else {
		recipients, copies, err = mailer.Audience{
			ToOperator:  *toOperator,
			ToDev:       *toDev,
			Dev:         strings.TrimSpace(os.Getenv("FLEET_DEV_EMAIL")),
			ToFlag:      *to,
			CCFlag:      *cc,
			DigestTo:    os.Getenv("DIGEST_TO"),
			DigestCC:    os.Getenv("DIGEST_CC"),
			Operator:    operator,
			AllowRaw:    vmAllow,
			CCFromAllow: mailer.Truthy(os.Getenv("DIGEST_CC_FROM_ALLOW_TO")),
		}.Resolve()
		if err != nil {
			return die("%s", safelog.Line(err.Error()))
		}

		// The developer's own address is pre-approved the way the
		// operator's is: it is set in a root-owned settings file, and a test send
		// goes there and nowhere else.
		preapproved := operator
		if *toDev {
			preapproved = strings.TrimSpace(os.Getenv("FLEET_DEV_EMAIL"))
		}
		if err := mailer.CheckAllowed(recipients, copies,
			vmAllow, os.Getenv("DIGEST_TO"),
			preapproved, *approve); err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
	}
	if *requireApproval && !*approve {
		return die("this send is marked as requiring approval and --approve was not passed")
	}

	var body string
	if *htmlPath != "" {
		// #nosec G304 -- an operator-supplied path to a file this fleet just
		// rendered. Reading it is the point of the command.
		b, err := os.ReadFile(*htmlPath)
		if err != nil {
			return die("reading %s: %s", safelog.Line(*htmlPath), safelog.Line(err.Error()))
		}
		body = string(b)
	} else {
		replyTo := os.Getenv("CTI_REPLY_MAILBOX")
		if replyTo == "" {
			replyTo = mailbox
		}
		body = mailer.EscalationHTML(*message, *boardID, replyTo)
	}
	var added bool
	if body, added = mailer.WithAttribution(body); added {
		logf("attribution: the body lacked FLEET_ATTRIBUTION, a credit line was added")
	}

	subj := mailer.Subject(*subject, *boardID, *message != "", time.Now())
	if *toDev {
		subj = "[DEV TEST] " + subj
	}
	attachments, skipped := loadAttachments(attach)
	for _, s := range skipped {
		logf("%s", s)
	}

	logf("from   : %s", safelog.Line(mailbox))
	logf("to     : %s", safelog.Line(strings.Join(recipients, ", ")))
	if len(copies) > 0 {
		logf("cc     : %s", safelog.Line(strings.Join(copies, ", ")))
	}
	logf("subject: %s", safelog.Line(subj))
	logf("size   : %d bytes html, %d attachment(s)", len(body), len(attachments))

	if *dryRun {
		logf("DRY RUN - nothing sent")
		out := map[string]any{
			"dry_run": true, "subject": subj,
			"to": recipients, "cc": orEmpty(copies), "refused": orEmpty(refused),
			"mode": "message",
		}
		if *htmlPath != "" {
			out["mode"] = "html"
			abs, err := filepath.Abs(*htmlPath)
			if err != nil {
				abs = *htmlPath
			}
			out["html"] = abs
		} else {
			// No file to point at in message mode, so hand back the rendered
			// body: the orchestrator should be able to read what it almost sent.
			out["body"] = body
		}
		emit(out)
		return exitOK
	}

	save := strings.EqualFold(strings.TrimSpace(*saveToSent), "true")
	g := graph.New(fleetenv.Secret("TENANT_ID"), fleetenv.Secret("CLIENT_ID"), fleetenv.Secret("CLIENT_SECRET"))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	res, err := g.SendMail(ctx, graph.SendMailRequest{
		From:            mailbox,
		To:              recipients,
		CC:              copies,
		Subject:         subj,
		HTML:            body,
		HighImportance:  mailer.HighImportance(subj),
		Attachments:     attachments,
		SaveToSentItems: &save,
	})
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	reqID := res.RequestID
	if reqID == "" {
		reqID = "unknown"
	}

	// sendMail returns 202 with no body, so there is no message id to capture.
	// request-id is what you give Microsoft support when a mail goes missing.
	// The status is the one Graph actually returned, not the one expected:
	// reporting 202 unconditionally would describe the code rather than the
	// call.
	logf("sent - HTTP %d, request-id %s", res.Status, safelog.Line(reqID))
	if *requestIDOut != "" {
		// The mail has gone: a file that cannot be written costs the
		// record its request-id ("unknown"), never the exit code.
		if err := writeRequestID(*requestIDOut, reqID); err != nil {
			logf("WARNING: sent, but could not write --request-id-out: %s", safelog.Line(err.Error()))
		}
	}
	emit(map[string]any{
		"sent": true, "status": res.Status, "request_id": reqID,
		"subject": subj, "to": recipients, "cc": orEmpty(copies), "refused": orEmpty(refused),
		"ts": time.Now().UTC().Format(time.RFC3339),
	})
	return exitOK
}

// ownerAllowlist is the owner lane's domain allowlist and what to call it in
// messages: owners.db's when it keeps one, else OWNER_ALLOW_DOMAINS. Never
// both - two lists, either of which might be the one in force, is how a
// domain somebody removed keeps receiving reports.
func ownerAllowlist(o appscan.Owners) (list, name string) {
	if domains, managed := o.AllowedDomains(); managed {
		if strings.TrimSpace(os.Getenv(mailer.OwnerAllowVar)) != "" {
			logf("note   : %s in %s is ignored - the allowed domains are in owners.db "+
				"(fleet-owners domain list); delete the line", mailer.OwnerAllowVar, fleetenv.CoreFile())
		}
		return strings.Join(domains, ","), "the allowed domains in owners.db"
	}
	return os.Getenv(mailer.OwnerAllowVar), mailer.OwnerAllowVar
}

// ownerCheckLine is --check's line for the owner lane: armed or off, and
// where its allowed domains come from (owners.db, or OWNER_ALLOW_DOMAINS
// without it). The same decision --armed and every send make.
func ownerCheckLine(o appscan.Owners, src string, err error) (state, text string) {
	if err != nil {
		return "FAIL ", "owners unreadable (" + err.Error() + ") - the owner lane cannot send"
	}
	list, name := ownerAllowlist(o)
	n := len(mailer.SplitList(list))
	from := ""
	if src != "" {
		from = ", owners from " + src
	}
	if n == 0 {
		return "none ", fmt.Sprintf("off - %s is empty, so no owner emails are sent%s", name, from)
	}
	return "OK   ", fmt.Sprintf("armed - %d allowed domain(s) in %s%s", n, name, from)
}

// ownerArmed is --lane owner --armed: whether the lane may send at all.
func ownerArmed() int {
	owners, src, _, err := appscan.LoadConfiguredOwners()
	if err != nil {
		return die("owners unreadable: %s", safelog.Line(err.Error()))
	}
	list, name := ownerAllowlist(owners)
	if len(mailer.SplitList(list)) == 0 {
		logf("owner lane: off - %s is empty (owners from %s)", name, safelog.Line(src.Name()))
		return exitOff
	}
	logf("owner lane: armed - %d allowed domain(s) in %s", len(mailer.SplitList(list)), name)
	// Said here so a dry run shows who is copied before anything is sent.
	team, refused := mailer.OwnerTeamCc(nil, nil, os.Getenv(mailer.OwnerCcVar), list)
	switch {
	case len(team) == 0 && len(refused) == 0:
		logf("owner lane: %s is unset - no security team copy", mailer.OwnerCcVar)
	default:
		logf("owner lane: copying %d address(es) from %s on every email", len(team), mailer.OwnerCcVar)
		for _, r := range refused {
			logf("owner lane: REFUSED %s in %s - not at a domain in %s, so not copied",
				safelog.Line(r), mailer.OwnerCcVar, name)
		}
	}
	return exitOK
}

// orEmpty renders a nil slice as [] rather than null. The runners parse this
// with json.load and a null where a list belongs is a needless special case.
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func emit(v map[string]any) {
	b, err := json.Marshal(v)
	if err != nil {
		logf("could not encode the result: %s", safelog.Line(err.Error()))
		return
	}
	fmt.Println(string(b))
}

// loadAttachments reads what it can and explains what it skipped.
//
// A missing or oversized attachment does not fail the send. The digest is the
// payload; the raw report is supporting evidence, and losing the evidence is
// not a reason to withhold the finding. Every skip is stated, because an
// attachment that silently did not arrive is worse than one that never
// existed.
func loadAttachments(paths []string) ([]graph.Attachment, []string) {
	var out []graph.Attachment
	var skipped []string
	for _, p := range paths {
		// #nosec G304 -- operator-supplied attachment path.
		b, err := os.ReadFile(p)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("skipping missing attachment %s",
				safelog.Line(p)))
			continue
		}
		if len(b) > maxInlineAttachment {
			skipped = append(skipped, fmt.Sprintf(
				"skipping %s: %d bytes exceeds the inline attachment limit",
				safelog.Line(p), len(b)))
			continue
		}
		ct := "text/plain"
		switch strings.ToLower(filepath.Ext(p)) {
		case ".md":
			ct = "text/markdown"
		case ".html", ".htm":
			ct = "text/html"
		case ".zip":
			ct = "application/zip"
		case ".pdf":
			ct = "application/pdf"
		}
		out = append(out, graph.Attachment{
			Name: filepath.Base(p), ContentType: ct, Bytes: b,
		})
	}
	return out, skipped
}

// ---------------------------------------------------------------- --check

// required and optional began as mailer.py's tables. They are kept here,
// not inline, so the preflight report and the documentation cannot drift.
var required = [][2]string{
	{"TENANT_ID", "Entra tenant the app registration lives in"},
	{"CLIENT_ID", "the app registration"},
	{"CLIENT_SECRET", "its secret - check the expiry date too"},
	{"GRAPH_MAILBOX", "mailbox the fleet reads and sends as"},
	{"FLEET_OPERATOR_EMAIL", "where escalations and failure alerts go"},
}

var optional = [][2]string{
	{"DIGEST_TO", "digest recipients; without it every send needs --to"},
	{"DIGEST_CC", "extra recipients on CC; also gated by VM_ALLOW_TO"},
	{"DIGEST_CC_FROM_ALLOW_TO", "true: also CC everyone on the allowlist"},
	{"VM_ALLOW_TO", "recipient allowlist, covers To AND Cc; falls back to DIGEST_TO (old name FLEET_ALLOW_TO still read)"},
	{"WAS_TO", "--lane was recipients; app-security, a different audience"},
	{"WAS_ALLOW_TO", "--lane was allowlist; NO fallback - unset means it will not send"},
	{"DOM_TO", "--lane dom recipients; the weekly domains check, security team only"},
	{"DOM_ALLOW_TO", "--lane dom allowlist; NO fallback - unset means it will not send"},
	{"VMSCAN_TO", "--lane vmscan recipients; the weekly Qualys VM scan report"},
	{"VMSCAN_ALLOW_TO", "--lane vmscan allowlist; NO fallback - unset means it will not send"},
	{"DEFENDER_TO", "--lane defender recipients; Defender for Cloud attack paths, security and IT infrastructure"},
	{"DEFENDER_ALLOW_TO", "--lane defender allowlist; NO fallback - unset means it will not send"},
	{"SUPPLIER_TO", "--lane supplier recipients; the supplier-request digest, security team only"},
	{"SUPPLIER_ALLOW_TO", "--lane supplier allowlist; NO fallback - unset means it will not send"},
	{"ASSESS_TO", "--lane assess recipients; the monthly compromise-assessment summary with the brief attached, security team only"},
	{"ASSESS_ALLOW_TO", "--lane assess allowlist; NO fallback - unset means it will not send"},
	{"ASSESS_SUMMARY_ONLY_TO", "--lane assess_summary_only recipients; the same summary without the brief (leadership)"},
	{"ASSESS_SUMMARY_ONLY_ALLOW_TO", "--lane assess_summary_only allowlist; NO fallback - unset means it will not send"},
	{"WAS_OWNER_CC", "--lane owner: the security team, copied on every owner email; each address must be at an allowed domain"},
	{"NVD_API_KEY", "without it NVD throttles to 5 requests/30s"},
	{"CLAUDE_CODE_OAUTH_TOKEN", "heartbeat only; digests do not need it"},
}

// versionManifest is written by install-fedora.sh in the config directory, so a
// binary can be compared against what the last install believed it put there.
var versionManifest = layout.Conf("version")

// reportVersion prints what this binary is, and whether it matches the
// install record.
//
// The question "what is production running?" has to be answerable by asking
// production. It previously was not: the installer built from whatever the
// checkout happened to be on and recorded nothing, so a stale checkout left
// binaries predating a feature while the installer printed "Installed".
func reportVersion() {
	v := version.Get()
	logf("version: %s", safelog.Line(v.String()))

	// #nosec G304 -- a fixed path under /etc, not operator-supplied.
	raw, err := os.ReadFile(versionManifest)
	if err != nil {
		// Normal on a workstation, and on a box installed before this
		// existed. Not a warning: an absent manifest is unknown, not wrong.
		return
	}
	recorded := ""
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "commit=") {
			recorded = strings.TrimPrefix(line, "commit=")
		}
	}
	if msg := v.Mismatch(recorded); msg != "" {
		logf("  WARNING: %s", safelog.Line(msg))
	}
}

func preflight(mailbox string) int {
	reportVersion()
	logf("config: %s", safelog.Line(fleetenv.Sources()))
	missing := 0
	for _, kv := range required {
		state := "OK  "
		if strings.TrimSpace(fleetenv.Secret(kv[0])) == "" {
			state = "UNSET"
			missing++
		}
		logf("  %s %-22s %s", state, kv[0], kv[1])
	}
	for _, kv := range optional {
		state := "OK  "
		if strings.TrimSpace(fleetenv.Secret(kv[0])) == "" {
			state = "none "
		}
		logf("  %s %-22s %s", state, kv[0], kv[1])
	}
	// The owner lane, as the lane itself decides it. Not the raw
	// OWNER_ALLOW_DOMAINS value: with owners.db keeping the allowed domains
	// that variable is ignored, and "unset means it will not send" printed
	// here was false - the check-in recorded it as fact (trace
	// checkin-20261118T103109). Optional, so never counted as missing.
	o, src, _, oerr := appscan.LoadConfiguredOwners()
	srcName := ""
	if src != nil {
		srcName = src.Name()
	}
	st, txt := ownerCheckLine(o, srcName, oerr)
	logf("  %s %-22s %s", st, "owner lane", safelog.Line(txt))
	if _, note, err := mailer.VMAllow(os.LookupEnv); err != nil {
		logf("  FAIL %s", safelog.Line(err.Error()))
		missing++
	} else if note != "" {
		logf("  note %s", safelog.Line(note))
	}
	if missing > 0 {
		logf("")
		logf("%d required setting(s) unset or in conflict. Set a secret with "+
			"`sudo cti-agent-secrets set NAME` and the rest in %s, then rerun.",
			missing, safelog.Line(fleetenv.CoreFile()))
		// Stop here deliberately: requesting a token without a tenant produces
		// an Entra error that describes the wrong problem.
		return exitFailure
	}

	g := graph.New(fleetenv.Secret("TENANT_ID"), fleetenv.Secret("CLIENT_ID"), fleetenv.Secret("CLIENT_SECRET"))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tok, err := g.AccessToken(ctx)
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	return reportRoles(tok, mailbox)
}

// requiredRoles maps a capability to the roles that satisfy it.
//
// Mail.ReadWrite SUPERSEDES Mail.Read. Graph's write role includes the read,
// so a tenant that prunes Mail.Read after granting Mail.ReadWrite is correctly
// configured - and a check that required the literal string "Mail.Read" would
// call that install broken. Least privilege and a check that recognises only
// one spelling of it are a bad combination.
var requiredRoles = []struct {
	what         string
	alternatives []string
}{
	{"read the CTI mailbox", []string{"Mail.Read", "Mail.ReadWrite"}},
	{"send the digest", []string{"Mail.Send"}},
}

// What reads a SharePoint file, narrowest first: Sites.Selected is one site,
// the other two are every site and file in the tenant.
var siteRoles = []string{"Sites.Selected", "Files.Read.All", "Sites.Read.All"}

// Needed only by one lane each. Reported, never fatal: not every install runs
// them, and a check that fails for a feature you chose not to use is a check
// people learn to ignore. Each entry: what it is for, the roles that satisfy
// it (narrowest first), and what happens without it. Pinned by
// the role tests in roles_test.go.
var optionalRoles = []struct {
	what         string
	alternatives []string
	without      string
}{
	{"move mail - cti-mailbox cleanup", []string{"Mail.ReadWrite"},
		"the cleanup lane will 403. Harmless if you are not running it"},
	{"read the network spreadsheet - cti-vmscan coverage", siteRoles,
		"the VM scan coverage check cannot read the subnets file. Harmless if " +
			"SUBNETS_DRIVE_ID is not set"},
}

// Sites.Selected is the narrow grant, and on its own it reaches nothing: IT
// must also give the app read access on the one site, and that grant is not in
// the token. So the token can show only that the role is there; reading the
// file is the test, and cti-vmscan --check does it.
const siteGrantNote = "the read grant on the site itself is not in the token - " +
	"sudo cti-agent cti-vmscan --check reads the file to prove it"

// usedRoles is every Graph permission this codebase actually calls:
//
//	GET  /users/{mbx}/mailFolders/{f}/messages   Mail.Read or Mail.ReadWrite
//	POST /users/{mbx}/sendMail                   Mail.Send
//	POST /users/{mbx}/messages/{id}/move         Mail.ReadWrite
//	GET  /drives/{d}/items/{i}/content           Sites.Selected (with a read
//	                                             grant on the site), or the
//	                                             broad Files.Read.All /
//	                                             Sites.Read.All
//
// Anything else consented is unused, and an unused APPLICATION permission on a
// daemon app is blast radius with no upside: a leaked client secret gets
// whatever the tenant consented to, not whatever the code calls.
var usedRoles = map[string]bool{
	"Mail.Read": true, "Mail.ReadWrite": true, "Mail.Send": true,
	"Sites.Selected": true, "Files.Read.All": true, "Sites.Read.All": true,
}

func reportRoles(tok, mailbox string) int {
	tid, appID, roles, err := claims(tok)
	if err != nil {
		return die("could not read the token: %s", safelog.Line(err.Error()))
	}
	logf("tenant=%s app=%s", safelog.Line(tid), safelog.Line(appID))
	shown := "(none)"
	if len(roles) > 0 {
		shown = strings.Join(roles, ", ")
	}
	logf("granted application roles: %s", safelog.Line(shown))

	has := map[string]bool{}
	for _, r := range roles {
		has[r] = true
	}

	ok := true
	for _, rr := range requiredRoles {
		if got := firstPresent(rr.alternatives, has); got != "" {
			logf("  OK       %-16s %s", got, rr.what)
			continue
		}
		logf("  MISSING  %s - %s. Add it in Entra and grant admin consent",
			strings.Join(rr.alternatives, " or "), rr.what)
		ok = false
	}
	for _, rr := range optionalRoles {
		if got := firstPresent(rr.alternatives, has); got != "" {
			logf("  OK       %-16s %s", got, rr.what)
			continue
		}
		logf("  absent   %s - %s: %s", strings.Join(rr.alternatives, " or "), rr.what, rr.without)
	}
	if has["Sites.Selected"] {
		logf("           %s", siteGrantNote)
	}
	var broad []string
	for _, r := range siteRoles[1:] {
		if has[r] {
			broad = append(broad, r)
		}
	}
	if len(broad) > 0 {
		logf("  BROAD    %s reach every site and file in the tenant; Sites.Selected "+
			"with a read grant on the one site is enough", strings.Join(broad, ", "))
	}

	// The unused-permission report. Not a style note: an app in front of us had
	// Directory.Read.All, User.Read.All and AuditLog.Read.All consented and
	// called by nothing, which is a far wider grant than the mail access it
	// actually uses.
	var extra []string
	for _, r := range roles {
		if !usedRoles[r] {
			extra = append(extra, r)
		}
	}
	if len(extra) > 0 {
		logf("  UNUSED   %d role(s) granted that this codebase never calls: %s",
			len(extra), safelog.Line(strings.Join(extra, ", ")))
		logf("           Nothing here reads the directory, lists users or reads " +
			"audit logs. Consider removing them - an application permission is " +
			"blast radius whether or not the code uses it.")
	}

	logf("sending mailbox: %s", safelog.Line(mailbox))
	if !ok {
		return exitFailure
	}
	return exitOK
}

func firstPresent(candidates []string, have map[string]bool) string {
	for _, c := range candidates {
		if have[c] {
			return c
		}
	}
	return ""
}

// claims decodes the JWT payload without verifying it.
//
// Verification is not the point and would need the tenant's signing keys: this
// token came from Entra over TLS moments ago, and the question being answered
// is "what did the tenant consent to", not "is this token genuine". A forged
// token would fail at Graph on the next call anyway.
func claims(tok string) (tenant, appID string, roles []string, err error) {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return "", "", nil, fmt.Errorf("not a JWT: %d segment(s)", len(parts))
	}
	// base64url, and Entra omits the padding.
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", nil, fmt.Errorf("claims are not base64url: %w", err)
	}
	var c struct {
		TID   string   `json:"tid"`
		AppID string   `json:"appid"`
		Roles []string `json:"roles"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return "", "", nil, fmt.Errorf("claims are not JSON: %w", err)
	}
	return c.TID, c.AppID, c.Roles, nil
}

// pick returns the first non-empty value.
//
// Used for the lane recipient list so that an explicit --to overrides
// <LANE>_TO. The allowlist is NOT overridable this way: --to still has to
// pass the lane's gate.
func pick(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// writeRequestID replaces path with the request-id and a newline, 0600.
func writeRequestID(path, id string) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(id + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
