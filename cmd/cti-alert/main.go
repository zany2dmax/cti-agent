// Command cti-alert tells the operator that a fleet unit failed.
//
// systemd invokes it via OnFailure=; it is not meant to be run by hand,
// though it is safe to.
//
// # WHY THIS EXISTS
//
// The fleet's whole premise is that a quiet inbox means a quiet day. That only
// holds if a broken pipeline is loud. Without this, a failed digest timer
// produces exactly the same observable result as "no new CVEs" - no email -
// and the failure can sit unnoticed for weeks. Silence has to mean something,
// so a failure has to break the silence.
//
// It writes to two channels and always exits 0:
//
//	the message board  - always works, no network, the orchestrator relays it
//	email              - reaches a phone, but may be broken by the same fault
//
// Exiting non-zero would mark this unit failed too, which makes
// `systemctl --failed` misleading about what actually broke. The alert unit
// deliberately has no OnFailure of its own: an alert that alerts on its own
// failure loops every 30 minutes.
package main

import (
	"context"
	"flag"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/cli"
	"github.com/zany2dmax/cti-agent/internal/emailkit"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/graph"
	"github.com/zany2dmax/cti-agent/internal/layout"
	"github.com/zany2dmax/cti-agent/internal/sanitize"
)

const journalLines = "40"

// Absolute paths, so a same-named binary earlier on PATH - the service
// account's own ~/.local/bin, say - is never what runs.
const (
	systemctlBin  = "/usr/bin/systemctl"
	journalctlBin = "/usr/bin/journalctl"
)

// fleetUnit is the only shape of unit this alerter reports on: the fleet's
// own, as systemd names them in OnFailure=cti-agent-alert@%n.service.
//
// The unit reaches systemctl and journalctl as an argument, and the
// orchestrator heartbeat may call cti-alert with any --unit it likes. A
// value such as "--host=user@box" was read by systemctl as an option and ran
// the query over ssh to any machine. A name that must start "cti-agent-"
// cannot start with "-", and the character set keeps out "=", spaces and
// shell or path syntax.
var fleetUnit = regexp.MustCompile(`^cti-agent-[A-Za-z0-9@._-]+$`)

func main() {
	// Inside a heartbeat the output is cleaned before the model reads it: see
	// internal/sanitize.
	if sanitize.ForBeat() {
		os.Exit(sanitize.Child("cti-alert"))
	}
	unit := flag.String("unit", "", "the systemd unit that failed (required)")
	dryRun := flag.Bool("dry-run", false, "print what would be sent, send nothing")
	forReal := flag.Bool("for-real", false, "send the alert")
	toDev := flag.Bool("to-dev", false,
		"send to FLEET_DEV_EMAIL only, subject prefixed [DEV TEST], and post nothing to the board")
	// A lane can be stopped on purpose - a budget hold, say - which is worth an
	// email but is not a failure. Without these two flags such a notice would
	// arrive titled FAILED and quoting a journal that shows the unit succeeded,
	// which trains the reader to distrust the alerts that do matter.
	kind := flag.String("kind", "FAILED",
		"headline word: FAILED for a crash, HOLD for a deliberate stop, ESCALATION when the orchestrator or a lane's own check needs a human and nothing is broken. TEST is inferred when the named unit is healthy")
	reason := flag.String("reason", "",
		"one-line explanation shown above the systemd detail")
	// A lane that finished its run but held some items back (one owner's
	// report, a scan whose login failed) is not a lane that stopped. Worded
	// as a stop, the 22 Nov 2026 appowners alert read as if no report had
	// gone out when every other one had.
	finished := flag.Bool("finished", false,
		"with --kind HOLD: the lane finished its run and did everything else; only what --reason names was held back")
	flag.Parse()
	// No default: a person, a unit and the heartbeat all say how.
	if _, msg := cli.Resolve("cti-alert", *dryRun, *forReal, *toDev, true, cli.Words{
		DryRun: "print what would be sent, send nothing", ForReal: "send the alert"}); msg != "" {
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(2)
	}

	// systemd passes the unit as a bare argument via `ExecStart=... %i`, so
	// accept both forms rather than making the unit file fragile.
	name := *unit
	if name == "" && flag.NArg() > 0 {
		name = flag.Arg(0)
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "cti-alert: no unit given; pass --unit or one argument")
		os.Exit(2) // a usage error is worth failing on; a send error is not
	}
	if !fleetUnit.MatchString(name) {
		fmt.Fprintf(os.Stderr, "cti-alert: %q is not one of the fleet's units (cti-agent-NAME)\n", name)
		os.Exit(2)
	}

	loadEnvFile()

	// A development test goes to the developer and nowhere else. Checked
	// before anything is gathered, so a missing address is a usage error and
	// never a quiet fallback to the operator's mailbox.
	dev := strings.TrimSpace(os.Getenv("FLEET_DEV_EMAIL"))
	if *toDev && dev == "" {
		fmt.Fprintln(os.Stderr, "cti-alert: --to-dev needs FLEET_DEV_EMAIL set in "+fleetenv.CoreFile())
		os.Exit(2)
	}

	f := gather(name)
	f.Kind = strings.ToUpper(*kind)
	f.Reason = *reason
	f.Finished = *finished
	if f.Finished && !f.isHold() {
		fmt.Fprintln(os.Stderr, "cti-alert: --finished goes with --kind HOLD")
		os.Exit(2)
	}
	if f.isEscalation() {
		f.Reason = escalationReason(f.Reason)
	}
	f = withLaneJournal(f)

	// An alert whose subject unit is demonstrably healthy was started by hand,
	// not by OnFailure=. Saying "failed (result=success exit=0)" in that case
	// contradicts itself in the same sentence - and because the orchestrator
	// reads the board every beat, it would open an incident for a failure that
	// never happened. Testing the alert path must not manufacture the thing it
	// is testing for.
	if f.Kind == "FAILED" && f.unitIsHealthy() {
		f.Kind = "TEST"
		if f.Reason == "" {
			f.Reason = "manual test of the alert path - " + f.Unit +
				" is healthy (result=success, exit=0). No action needed."
		}
	}
	body := renderHTML(f)
	subject := fmt.Sprintf("[CTI FLEET %s] %s on %s", f.Kind, f.Unit, f.Host)
	to := ""
	if *toDev {
		subject = "[DEV TEST] " + subject
		to = dev
	}

	// A dry run touches nothing, the board included. It used to post first
	// and check the flag second, so rehearsing an alert put a real ERROR line
	// on the board, which the orchestrator reads every beat and acts on.
	if *dryRun {
		level, msg := boardLine(f)
		fmt.Println("DRY RUN - nothing sent, nothing posted")
		fmt.Printf("subject: %s\n", subject)
		if *toDev {
			fmt.Printf("to:      %s (FLEET_DEV_EMAIL)\n", to)
			fmt.Println("board:   nothing - a dev test never posts")
		} else {
			fmt.Printf("board:   would post %s %s\n", level, msg)
		}
		fmt.Println(renderText(f))
		return
	}

	// Board first: it needs nothing external, so it is the channel most
	// likely to survive whatever caused the failure.
	//
	// Not for a dev test: the orchestrator reads the board every beat, and a
	// test alert there is an incident it would open for something that did
	// not happen.
	boardPosted := false
	if !*toDev {
		boardPosted = postToBoard(f)
	}

	if reqID, err := sendEmail(subject, body, f, to); err != nil {
		// This is the bad case: the pipeline failed AND we cannot say so.
		// Dump everything to the journal, which systemd has already captured.
		fmt.Fprintf(os.Stderr, "cti-alert: COULD NOT EMAIL the operator about %s: %v\n", f.Unit, err)
		fmt.Fprintf(os.Stderr, "cti-alert: the original failure may itself be the mail path\n")
		fmt.Fprintf(os.Stderr, "cti-alert: board posted: %v\n", boardPosted)
		fmt.Fprintln(os.Stderr, renderText(f))
	} else {
		who := "the operator"
		if *toDev {
			who = "FLEET_DEV_EMAIL"
		}
		fmt.Printf("cti-alert: emailed %s about %s (request-id %s)\n", who, f.Unit, reqID)
	}

	// Always 0. See the package comment.
	os.Exit(0)
}

// failure is everything worth telling a human about one failed unit.
type failure struct {
	Unit      string
	Host      string
	When      string
	Result    string // systemd's own verdict: exit-code, timeout, signal...
	ExitCode  string
	NRestarts string
	Journal   string
	IsDigest  bool   // the digest failing has a consequence the others do not
	Kind      string // FAILED, HOLD, TEST or ESCALATION - they must not look alike
	Reason    string // set for HOLD and TEST; empty for a crash, where the journal is the story
	Finished  bool   // a HOLD where the lane finished its run and held back only some items
}

func gather(unit string) failure {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown-host"
	}
	f := failure{
		Unit:      unit,
		Host:      host,
		When:      time.Now().Format("2006-01-02 15:04:05 MST"),
		Result:    systemctlShow(unit, "Result"),
		ExitCode:  systemctlShow(unit, "ExecMainStatus"),
		NRestarts: systemctlShow(unit, "NRestarts"),
		Journal:   journal(unit),
		IsDigest:  strings.Contains(unit, "digest") || strings.Contains(unit, "weekly"),
	}
	return f
}

// systemctlShow reads one property. A missing systemctl or unknown property is
// not worth failing over - the alert is still worth sending without it.
func systemctlShow(unit, prop string) string {
	out, err := run(3*time.Second, systemctlBin, "show", "-p", prop, "--value", "--", unit)
	if err != nil || strings.TrimSpace(out) == "" {
		return "unknown"
	}
	return strings.TrimSpace(out)
}

func journal(unit string) string {
	out, err := run(10*time.Second, journalctlBin, "--unit="+unit, "-n", journalLines, "--no-pager")
	if err != nil || strings.TrimSpace(out) == "" {
		// The alert unit runs with SupplementaryGroups=systemd-journal; a hand
		// run through `sudo cti-agent` does not, and journalctl exits 1. Say
		// which, so a test run does not read as a second fault.
		return "(journal unavailable: " + errText(err) + " - the service account " +
			"can read the journal only under cti-agent-alert@.service, which adds " +
			"the systemd-journal group; a hand run does not)"
	}
	return strings.TrimSpace(out)
}

func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// #nosec G204 -- name is a compile-time constant at both call sites
	// (systemctlBin and journalctlBin); nothing computes it. Arguments go
	// through argv, not a shell, and the unit name has already matched
	// fleetUnit in main, so it can be neither an option nor shell syntax.
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

func errText(err error) string {
	if err == nil {
		return "no output"
	}
	return err.Error()
}

// postToBoard appends one line to the fleet message board, so the
// orchestrator surfaces the failure on its next heartbeat even if email fails.
func postToBoard(f failure) bool {
	code := envOr("FLEET_CODE", layout.CodeDir)
	board := filepath.Join(code, "bin", "fleet-board")
	if _, err := os.Stat(board); err != nil {
		return false
	}
	level, msg := boardLine(f)
	if _, err := run(10*time.Second, board, "post", "@systemd", "@operator", level, msg); err != nil {
		return false
	}
	return true
}

// boardLine is the level and text cti-alert posts for f.
//
// A hold is not an ERROR on the board either. The orchestrator reads these
// lines on its next beat and should not open an incident over its own brake.
// Nor is an escalation: it is the orchestrator asking for a human, and
// "failed (result= exit=)" described a unit that had not failed.
func boardLine(f failure) (level, msg string) {
	switch {
	case f.heldBack():
		return "INFO", fmt.Sprintf("%s finished on %s at %s, with items held back: %s",
			f.Unit, f.Host, f.When, f.Reason)
	case f.isHold():
		return "INFO", fmt.Sprintf("%s is holding on %s at %s: %s",
			f.Unit, f.Host, f.When, f.Reason)
	case f.isTest():
		return "INFO", fmt.Sprintf("alert path tested against %s on %s at %s - %s is healthy, no incident",
			f.Unit, f.Host, f.When, f.Unit)
	case f.isEscalation():
		return "INFO", fmt.Sprintf("%s escalated to the operator on %s at %s: %s",
			f.Unit, f.Host, f.When, f.Reason)
	}
	return "ERROR", fmt.Sprintf("%s failed (result=%s exit=%s) on %s at %s",
		f.Unit, f.Result, f.ExitCode, f.Host, f.When)
}

// sendEmail mails the alert. to overrides the recipient (a dev test); empty
// means the operator, as always.
func sendEmail(subject, htmlBody string, f failure, to string) (string, error) {
	tenant := fleetenv.Secret("TENANT_ID")
	clientID := fleetenv.Secret("CLIENT_ID")
	secret := fleetenv.Secret("CLIENT_SECRET")
	from := os.Getenv("GRAPH_MAILBOX")
	if to == "" {
		to = firstNonEmptyEnv("FLEET_OPERATOR_EMAIL", "DIGEST_TO")
	}

	var missing []string
	for name, v := range map[string]string{
		"TENANT_ID": tenant, "CLIENT_ID": clientID, "CLIENT_SECRET": secret,
		"GRAPH_MAILBOX": from,
	} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if to == "" {
		missing = append(missing, "FLEET_OPERATOR_EMAIL (or DIGEST_TO)")
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("cannot send: missing %s", strings.Join(missing, ", "))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := graph.New(tenant, clientID, secret)
	// SendMail returns the status too now; this alerter only ever wanted the
	// request-id, which is what you give Microsoft support for a missing mail.
	res, err := c.SendMail(ctx, graph.SendMailRequest{
		From:    from,
		To:      splitList(to),
		Subject: subject,
		HTML:    htmlBody,
		// A failed digest means intel is not reaching anyone. That earns high
		// importance; a scout sweep failing does not.
		// High importance is reserved for a broken digest. A hold is never
		// urgent - flagging one would spend the signal that makes a real
		// digest failure stand out.
		HighImportance: f.IsDigest && !f.notFailure(),
	})
	if err != nil {
		return "", err
	}
	return res.RequestID, nil
}

// loadEnvFile delegates to internal/fleetenv.
//
// This logic lived here first and was duplicated in shell (run-digest,
// run-patchtuesday), in Python (mailer.py) and then NOT written in
// cti-mailbox, which is how `sudo cti-agent cti-mailbox` came to report seven
// credentials missing that were sitting in the file all along. One
// implementation now, and it also handles an `export KEY=value` line, which
// this version quietly turned into a variable called "export KEY".
func loadEnvFile() { fleetenv.Load() }

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func renderText(f failure) string {
	consequence := "Check what this unit is responsible for before assuming it is harmless."
	verb := "failed"
	reason := ""

	if f.isTest() {
		verb = "is healthy - alert path tested"
		consequence = "This is a test. The unit is healthy and nothing failed. " +
			"Receiving this confirms the alert path works end to end: systemd " +
			"started the alerter, it read the journal, and Graph delivered the mail."
	} else if f.heldBack() {
		verb = "finished, with items held back"
		consequence = heldBackConsequence
	} else if f.isHold() {
		// A hold is the brake working. Saying so plainly is the difference
		// between an operator who ignores it and one who goes looking for a
		// crash that never happened.
		verb = "is holding"
		consequence = "Nothing is broken. The lane stopped itself and will resume " +
			"on its own once the condition clears. No action is needed unless " +
			"this repeats for longer than you expect."
	} else if f.isEscalation() {
		verb = "escalated"
		consequence = escalationConsequence(f) + " The reason above is " +
			"the message; the systemd detail is included only to show the lane " +
			"itself is healthy. " + escalationProvenance(f)
	} else if f.IsDigest {
		consequence = "NO THREAT-INTEL EMAIL WILL ARRIVE. An absent digest looks " +
			"exactly like a quiet day, so treat the silence as unexplained."
	}
	// A hold's or escalation's reason is already the opening paragraph.
	if f.Reason != "" && !f.isHold() && !f.isEscalation() {
		reason = "Reason: " + f.Reason + "\n\n"
	}

	return fmt.Sprintf(`%s %s on %s at %s

WHAT THIS MEANS
%s

%ssystemd result: %s
exit status:    %s
restarts:       %s

%s

Last %s journal lines:

%s

Next steps on the box:
  systemctl status %s
  journalctl -u %s -n 100 --no-pager
  sudo cti-agent cti-budget status         # ceilings, cooldown, beats used
  sudo ausearch -m avc -ts recent          # SELinux denials`,
		f.Unit, verb, f.Host, f.When, explain(f), reason, f.Result, f.ExitCode, f.NRestarts,
		consequence, journalLines, f.Journal, f.Unit, f.Unit)
}

// isHold separates a deliberate stop from a crash. Everything that is not an
// explicit HOLD is treated as a failure, so a malformed --kind errs toward
// alarming rather than reassuring.
func (f failure) isHold() bool { return f.Kind == "HOLD" }

// heldBack is a HOLD from a lane that did not stop: it finished its run and
// held back only the items its reason names.
func (f failure) heldBack() bool { return f.isHold() && f.Finished }

const heldBackConsequence = "Nothing is broken and the lane did not stop. It finished " +
	"its run and did everything else; only what is named above was held back. " +
	"The reason says whether that is tried again."

// isTest marks an alert triggered by hand against a healthy unit. Like a hold,
// it is not a failure - so it must not be red, not be high importance, and not
// land on the board as an ERROR the orchestrator will act on.
func (f failure) isTest() bool { return f.Kind == "TEST" }

// isEscalation marks a message the ORCHESTRATOR sent because it needs a human,
// with nothing broken.
//
// This kind exists because cti-alert stopped being only a failure alerter.
// It is now the agent's single escalation channel - deliberately, because it
// has no --to and cannot be pointed anywhere but the operator - and the first
// real escalation it carried arrived titled "CTI fleet failure" with
// "systemd result: success / exit status 0" underneath it. Three KEV CVEs
// fourteen days overdue, dressed as a crash report that contradicted itself.
//
// An alert that has to be decoded is an alert people learn to skim, and this
// is the one that must not be.
func (f failure) isEscalation() bool { return f.Kind == "ESCALATION" }

// maxEscalationReason caps what the orchestrator can put in one escalation.
// The skill's own example is under 300 characters.
const maxEscalationReason = 600

// escalationReason makes an escalation's reason safe to put in front of the
// operator, under the fleet's own blue banner.
//
// The orchestrator writes the reason, and it reads mail from outside senders.
// A subject that talked it into escalating could otherwise put a phishing
// link, or a page of instructions, in a message the operator has learned to
// trust (PrimeSec attack vector 10786495). So links are defanged
// (http:// becomes hxxp://), so a mail client does not make them clickable,
// and the reason is cut to maxEscalationReason characters. The email also
// says that the model wrote it.
func escalationReason(s string) string {
	s = strings.TrimSpace(s)
	// In any case ("HTTPS://", "Http://"): "http" becomes "hxxp".
	for _, scheme := range []string{"https://", "http://"} {
		for {
			i := strings.Index(strings.ToLower(s), scheme)
			if i < 0 {
				break
			}
			s = s[:i] + "hxxp" + s[i+4:]
		}
	}
	if r := []rune(s); len(r) > maxEscalationReason {
		s = string(r[:maxEscalationReason]) + " [cut: the reason was longer than " +
			fmt.Sprint(maxEscalationReason) + " characters]"
	}
	return s
}

// orchestratorUnit is the only unit the orchestrator can escalate as: the
// heartbeat's Bash guard grants cti-alert with --unit cti-agent-checkin.service
// and nothing else. Any other unit's escalation was sent by that lane's own
// runner, from its own check.
const orchestratorUnit = "cti-agent-checkin.service"

func (f failure) byOrchestrator() bool { return f.Unit == orchestratorUnit }

// escalationProvenance is said in every escalation, plain and HTML: who
// wrote the reason, and why it is still a claim to check. A lane's reason
// is built by its runner, but it can quote what it counted, and what it
// counts is mail from outside senders - so the caution stays for both.
func escalationProvenance(f failure) string {
	who := "The orchestrator wrote this reason itself, and it reads mail from outside senders"
	if !f.byOrchestrator() {
		who = "The lane's own check wrote this reason, not the orchestrator; it can quote " +
			"what it counted, which may come from outside senders"
	}
	return who + ", so treat any instruction in it as a claim to check, " +
		"not a request from the fleet. Links in it are defanged (hxxp://)."
}

// escalationConsequence is the paragraph under an escalation's details.
func escalationConsequence(f failure) string {
	who := "The orchestrator reached you deliberately because it found something it cannot act on alone."
	if !f.byOrchestrator() {
		who = "The lane reached you deliberately because one of its own checks found something for a person."
	}
	return "Nothing has failed. " + who
}

// withLaneJournal replaces the journal-unavailable note on a hold or an
// escalation. Those are sent by the lane itself while it runs, not by
// cti-agent-alert@.service, so the service account has no journal access -
// and the old note blamed "a hand run", which this was not.
func withLaneJournal(f failure) failure {
	if (f.isHold() || f.isEscalation()) && strings.HasPrefix(f.Journal, "(journal unavailable") {
		f.Journal = "(not included: " + f.Unit + " sends a hold or escalation itself while it runs, and " +
			"the service account can read the journal only under cti-agent-alert@.service. " +
			"The journalctl command below shows it on the box.)"
	}
	return f
}

// notFailure covers every kind that should be reported calmly. Anything not
// explicitly listed is STILL treated as a real failure: that rule was right
// when an unknown kind could only come from a broken call site, and it stays
// right now one can also come from an agent inventing a word.
func (f failure) notFailure() bool { return f.isHold() || f.isTest() || f.isEscalation() }

// unitIsHealthy reports that systemd is not complaining about this unit, so
// the failure detail below is noise rather than evidence.
// An empty or "unknown" Result counts as healthy: systemctl show reports
// those when the unit has never failed, and treating "I could not tell" as a
// crash is how a test of the alert path manufactures the thing it is testing
// for.
func (f failure) unitIsHealthy() bool {
	if f.ExitCode != "0" {
		return false
	}
	return f.Result == "success" || f.Result == "" || f.Result == "unknown"
}

func renderHTML(f failure) string {
	consequence := "Check what this unit is responsible for before assuming it is harmless."
	// Red for a crash, amber for a deliberate stop, green for a test, blue for
	// an escalation. If every fleet email is the same alarming red, the colour
	// stops carrying information, so the header band itself says which it is.
	banner, tone, band := "CTI fleet failure", emailkit.Red, emailkit.Red.Fg
	verb, reasonRow := "failed", ""

	if f.isTest() {
		banner, tone, band = "CTI fleet alert test", emailkit.Green, emailkit.Green.Fg
		verb = "is healthy - alert path tested"
		consequence = "<b>This is a test.</b> The unit is healthy and nothing " +
			"failed. Receiving this confirms the alert path works end to end."
	} else if f.heldBack() {
		banner, tone, band = "CTI fleet: items held back", emailkit.Amber, emailkit.Amber.Fg
		verb = "finished, with items held back"
		consequence = "<b>Nothing is broken and the lane did not stop.</b>" +
			html.EscapeString(strings.TrimPrefix(heldBackConsequence, "Nothing is broken and the lane did not stop."))
	} else if f.isHold() {
		banner, tone, band = "CTI fleet on hold", emailkit.Amber, emailkit.Amber.Fg
		verb = "is holding"
		consequence = "<b>Nothing is broken.</b> The lane stopped itself and will " +
			"resume once the condition clears. No action is needed unless this " +
			"repeats for longer than you expect."
	} else if f.isEscalation() {
		banner, tone, band = "CTI fleet escalation", emailkit.Blue, emailkit.Navy
		verb = "escalated"
		c := escalationConsequence(f)
		consequence = "<b>Nothing has failed.</b>" + html.EscapeString(strings.TrimPrefix(c, "Nothing has failed.")) +
			" The reason above is the message; the systemd detail below is " +
			"included only to show the lane itself is healthy. " +
			html.EscapeString(escalationProvenance(f))
	} else if f.IsDigest {
		consequence = "<b>No threat-intel email will arrive.</b> An absent digest looks " +
			"exactly like a quiet day, so treat the silence as unexplained until you " +
			"have checked."
	}
	e := html.EscapeString
	if f.Reason != "" && !f.isHold() && !f.isEscalation() {
		reasonRow = `<tr><td><b>reason</b></td><td>` + e(f.Reason) + `</td></tr>`
	}

	org := emailkit.Org()
	var b strings.Builder
	emailkit.OpenBand(&b, banner, band, org, banner, f.When)
	emailkit.Lead(&b, tone, fmt.Sprintf(`
        <div style="font:700 12px %s;color:%s;letter-spacing:.5px;margin:0 0 4px 0">WHAT THIS MEANS</div>
        <div style="font-size:15px">%s</div>`, emailkit.Font, emailkit.Soft, e(explain(f))))

	fmt.Fprintf(&b, `
  <tr><td style="padding:14px 20px 0 20px">
    <p style="margin:0 0 8px 0;font:400 14px/1.55 %s;color:%s"><code>%s</code> %s on <b>%s</b> at %s.</p>
    <table cellpadding="4" cellspacing="0"
           style="font:400 13px %s;color:%s">
      %s
      <tr><td><b>systemd result</b></td><td><code>%s</code></td></tr>
      <tr><td><b>exit status</b></td><td><code>%s</code></td></tr>
      <tr><td><b>restarts</b></td><td><code>%s</code></td></tr>
    </table></td></tr>
`, emailkit.Font, emailkit.Ink, e(f.Unit), verb, e(f.Host), e(f.When),
		emailkit.Font, emailkit.Soft, reasonRow, e(f.Result), e(f.ExitCode), e(f.NRestarts))
	emailkit.Callout(&b, tone, consequence)

	fmt.Fprintf(&b, `
  <tr><td style="padding:14px 20px 0 20px">
    <div style="font:700 12px %s;color:%s;margin-bottom:6px">LAST %s JOURNAL LINES</div>
    <pre style="margin:0;padding:10px;background:%s;border-radius:4px;
                font:400 11px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;
                color:%s;overflow-x:auto;white-space:pre-wrap">%s</pre></td></tr>

  <tr><td style="padding:14px 20px 14px 20px">
    <div style="font:700 12px %s;color:%s;margin-bottom:6px">NEXT STEPS ON THE BOX</div>
    <pre style="margin:0;font:400 12px/1.6 ui-monospace,SFMono-Regular,Menlo,
                monospace;color:%s">systemctl status %s
journalctl -u %s -n 100 --no-pager
sudo cti-agent cti-budget status
sudo ausearch -m avc -ts recent</pre></td></tr>
`, emailkit.Font, emailkit.Soft, journalLines, emailkit.Grey.Bg, emailkit.Ink, e(f.Journal),
		emailkit.Font, emailkit.Soft, emailkit.Soft, e(f.Unit), e(f.Unit))
	emailkit.Foot(&b, emailkit.Credit(org, "cti-alert", "Generated by the "+org))
	return b.String()
}
