// cti-mailbrief is the mailbrief lane: the daily rollup of a personal Proton
// mailbox. It reads what cti-proton read, sorts each new message into Needs
// you, Needs a reply, Worth a look, Routine or Junk, and mails the owner one
// rollup through Proton Mail Bridge. See internal/mailbrief.
//
//	cti-mailbrief --in intake.json --out DIR --for-real   sort, send, record
//	cti-mailbrief --in intake.json --out DIR --dry-run    sort and render; send and record nothing
//	cti-mailbrief --in intake.json --out DIR --to-dev     send only to FLEET_DEV_EMAIL; record nothing
//	cti-mailbrief --check                                 settings, does the model answer, and can it log in to Bridge's SMTP?
//
// run-mailbrief runs it, after cti-proton and the checks on the claude binary.
// It can send mail and it cannot move or change any: it never opens a mailbox
// (a test holds it to that).
//
// # SETTINGS
//
//   - MAILBRIEF_TO, MAILBRIEF_ALLOW_TO: the rollup's recipients and the list
//     they must be on. No fallback: unset means it does not send.
//   - MAILBRIEF_PROVIDER: claude (default), ollama, or none (nothing sorted).
//   - MAILBRIEF_MODEL: the Claude model (default haiku). CLAUDE_BIN: the CLI.
//   - MAILBRIEF_OLLAMA_URL (default http://127.0.0.1:11434, loopback only),
//     MAILBRIEF_OLLAMA_MODEL (required with ollama).
//   - MAILBRIEF_VIP, MAILBRIEF_KNOWN: the owner's sender lists, addresses or
//     @domains. MAILBRIEF_INTERESTS: a line of the owner's interests.
//   - MAILBRIEF_MAX (default 150) and MAILBRIEF_BUDGET_SECONDS (default 1200):
//     at most this many new messages sorted in one run, in this long.
//   - MAILBRIEF_INSTRUCTIONS: the model's instructions (default
//     $FLEET_CODE/agents/mailbrief/CLAUDE.md).
//   - PROTON_SMTP_ADDR (default 127.0.0.1:1025), PROTON_SMTP_SECURITY
//     (starttls), and the proton lane's PROTON_BRIDGE_CERT, PROTON_BRIDGE_USER
//     and PROTON_BRIDGE_PASSWORD.
//   - MAILCLEAN_FOLDER, MAILCLEAN_WAIT_HOURS: read only to tell the owner
//     where Junk will go, when the mailclean lane is in FLEET_LANES.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/audit"
	"github.com/zany2dmax/cti-agent/internal/cli"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/layout"
	"github.com/zany2dmax/cti-agent/internal/mailbrief"
	"github.com/zany2dmax/cti-agent/internal/modelcall"
	"github.com/zany2dmax/cti-agent/internal/protonintake"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/smtpsend"
)

const usage = "usage: cti-mailbrief --in FILE --out DIR (--dry-run | --for-real | --to-dev) | cti-mailbrief --check"

type deps struct {
	now   func() time.Time
	judge func() (mailbrief.Judge, error)
	send  func(b mailbrief.Bridge, m smtpsend.Message) error
	check func(b mailbrief.Bridge) error
	ping  func(j mailbrief.Judge) error
}

func main() {
	fleetenv.Load()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, deps{now: time.Now, judge: newJudge, send: sendBridge, check: checkBridge, ping: pingJudge}))
}

func sendBridge(b mailbrief.Bridge, m smtpsend.Message) error {
	pin, err := b.Pin()
	if err != nil {
		return err
	}
	return smtpsend.Send(b.SMTP(pin), b.User, b.Password, m)
}

func checkBridge(b mailbrief.Bridge) error {
	pin, err := b.Pin()
	if err != nil {
		return err
	}
	return smtpsend.Check(b.SMTP(pin), b.User, b.Password)
}

// pingJudge makes one real call, so --check proves the credential works
// rather than only that one is set: a revoked token passes every other check
// and then refuses every message of the next run. The answer is not used;
// only whether the model answered. One short call, billed like any other.
func pingJudge(j mailbrief.Judge) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	_, err := j.Judge(ctx, "This is a connection test from cti-mailbrief --check, not a message. Answer with anything.")
	return err
}

// newJudge is the model MAILBRIEF_PROVIDER names, or nil for none.
func newJudge() (mailbrief.Judge, error) {
	instrPath := mailbrief.Env("MAILBRIEF_INSTRUCTIONS", filepath.Join(codeDir(), "agents", "mailbrief", "CLAUDE.md"))
	read := func() (string, error) {
		// #nosec G304,G703 -- the fleet's own instructions file, root-owned under /opt/cti-agent.
		b, err := os.ReadFile(instrPath)
		if err != nil {
			return "", fmt.Errorf("the model's instructions: %w", err)
		}
		return string(b), nil
	}
	switch p := strings.ToLower(mailbrief.Env("MAILBRIEF_PROVIDER", "claude")); p {
	case "none":
		return nil, nil
	case "claude":
		instr, err := read()
		if err != nil {
			return nil, err
		}
		// The same rules run-mailbrief applies, so --check (run by
		// run-credcheck with no CLAUDE_BIN) runs only a root-owned CLI.
		bin, err := modelcall.FindTrusted(os.Getenv("CLAUDE_BIN"))
		if err != nil {
			return nil, err
		}
		return mailbrief.Claude{Bin: bin, Model: mailbrief.Env("MAILBRIEF_MODEL", "haiku"),
			Instructions: instr, Timeout: 3 * time.Minute}, nil
	case "ollama":
		instr, err := read()
		if err != nil {
			return nil, err
		}
		o := mailbrief.Ollama{URL: mailbrief.Env("MAILBRIEF_OLLAMA_URL", "http://127.0.0.1:11434"),
			Model: strings.TrimSpace(os.Getenv("MAILBRIEF_OLLAMA_MODEL")), Instructions: instr, Timeout: 5 * time.Minute}
		if o.Model == "" {
			return nil, errors.New("MAILBRIEF_PROVIDER=ollama needs MAILBRIEF_OLLAMA_MODEL")
		}
		if _, err := mailbrief.CheckOllamaURL(o.URL); err != nil {
			return nil, err
		}
		return o, nil
	default:
		return nil, fmt.Errorf("MAILBRIEF_PROVIDER=%q: want claude, ollama or none", safelog.Line(p))
	}
}

func codeDir() string { return mailbrief.Env("FLEET_CODE", layout.CodeDir) }

func stateDir() string {
	return filepath.Join(mailbrief.Env("FLEET_HOME", layout.StateDir), "state")
}

// SeenPath and MovesPath are the lane's two logs.
func seenPath() string  { return filepath.Join(stateDir(), "mailbrief-seen.json") }
func movesPath() string { return filepath.Join(stateDir(), "mailclean-moves.json") }

func intSetting(name string, def, lo, hi int) (int, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s=%q: want a number from %d to %d", name, safelog.Line(v), lo, hi)
	}
	return n, nil
}

func lists() (mailbrief.Lists, error) {
	vip, err := mailbrief.ParseList("MAILBRIEF_VIP", os.Getenv("MAILBRIEF_VIP"))
	if err != nil {
		return mailbrief.Lists{}, err
	}
	known, err := mailbrief.ParseList("MAILBRIEF_KNOWN", os.Getenv("MAILBRIEF_KNOWN"))
	if err != nil {
		return mailbrief.Lists{}, err
	}
	return mailbrief.Lists{VIP: vip, Known: known}, nil
}

func recipients(toDev bool) ([]string, error) {
	if toDev {
		dev := strings.TrimSpace(os.Getenv("FLEET_DEV_EMAIL"))
		if !validAddress(dev) {
			return nil, errors.New("--to-dev needs FLEET_DEV_EMAIL set to one address")
		}
		return []string{dev}, nil
	}
	return checkRecipients(os.Getenv("MAILBRIEF_TO"), os.Getenv("MAILBRIEF_ALLOW_TO"), os.Getenv("FLEET_OPERATOR_EMAIL"))
}

// cleanupOn reports whether the mailclean lane is enabled, and where it files.
func cleanupOn() (string, time.Duration) {
	on := false
	for _, l := range strings.FieldsFunc(os.Getenv("FLEET_LANES"), func(r rune) bool { return r == ',' || r == ' ' }) {
		if l == "mailclean" {
			on = true
		}
	}
	if !on {
		return "", 0
	}
	h, err := intSetting("MAILCLEAN_WAIT_HOURS", 24, 12, 24*14)
	if err != nil {
		h = 24
	}
	return mailbrief.Env("MAILCLEAN_FOLDER", "Folders/Fleet-Junk"), time.Duration(h) * time.Hour
}

func run(args []string, stdout, stderr io.Writer, d deps) int {
	logf := func(format string, a ...any) {
		_, _ = fmt.Fprintln(stderr, "[mailbrief] "+safelog.LineMax(fmt.Sprintf(format, a...), 4000))
	}
	fs := flag.NewFlagSet("cti-mailbrief", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "", "the mail cti-proton read (its --out file)")
	out := fs.String("out", "", "write the rollup here: rollup.subject, rollup.html, rollup.txt")
	check := fs.Bool("check", false, "check the settings, make one test call to the model, and log in to Bridge's SMTP; send nothing")
	dry := fs.Bool("dry-run", false, "sort and render; send and record nothing")
	real := fs.Bool("for-real", false, "sort, send the rollup and record what it listed")
	dev := fs.Bool("to-dev", false, "send only to FLEET_DEV_EMAIL; record nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	b := mailbrief.LoadBridge()
	if *check {
		return runCheck(b, stdout, d)
	}
	mode, msg := cli.Resolve("cti-mailbrief", *dry, *real, *dev, true, cli.Words{
		DryRun: "sort and render the rollup; send and record nothing", ForReal: "send the rollup and record what it listed"})
	if msg != "" {
		_, _ = fmt.Fprintln(stderr, msg)
		return 2
	}
	if *in == "" || *out == "" {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	now := d.now()

	l, err := lists()
	if err != nil {
		logf("FAIL: %s", err)
		return 1
	}
	maxN, err := intSetting("MAILBRIEF_MAX", 150, 1, protonintake.MaxMessages)
	if err != nil {
		logf("FAIL: %s", err)
		return 1
	}
	budget, err := intSetting("MAILBRIEF_BUDGET_SECONDS", 1200, 60, 3600)
	if err != nil {
		logf("FAIL: %s", err)
		return 1
	}
	to, err := recipients(mode.ToDev)
	if err != nil && !mode.DryRun {
		logf("FAIL: %s", err)
		return 1
	} else if err != nil {
		logf("note: %s (a dry run renders anyway)", err)
	}

	intake, err := protonintake.Read(*in, now, protonintake.DefaultMaxAge)
	if err != nil {
		logf("FAIL: reading the intake %s: %s", *in, err)
		return 1
	}
	seen, err := mailbrief.ReadSeen(seenPath(), now)
	if err != nil {
		logf("FAIL: the seen log %s is damaged: %s. Move it aside to start again; the next rollup then lists the last few days' mail again", seenPath(), err)
		return 1
	}
	moves, err := mailbrief.ReadMoves(movesPath(), now)
	if err != nil {
		logf("warn: the moves log is unreadable (%s); the rollup will not list what was moved", err)
	}

	// What is new: not listed before, not the fleet's own rollup.
	self := strings.ToLower(b.User)
	var fresh []mailbrief.Message
	for _, m := range intake.Messages {
		if _, done := seen.Entries[m.ID]; done || mailbrief.OwnMail(m, self) {
			continue
		}
		fresh = append(fresh, m)
	}
	// Oldest first, so a flood defers the newest to tomorrow and nothing is skipped.
	sort.SliceStable(fresh, func(i, j int) bool { return fresh[i].Received.Before(fresh[j].Received) })
	deferred := 0
	if len(fresh) > maxN {
		deferred = len(fresh) - maxN
		fresh = fresh[:maxN]
	}
	logf("%d new message(s) to sort (%d in the intake, %d over MAILBRIEF_MAX left for the next run)", len(fresh), len(intake.Messages), deferred)

	j, jerr := d.judge()
	if jerr != nil {
		logf("warn: no model (%s): every message is listed as Not sorted", jerr)
	} else if j == nil {
		logf("MAILBRIEF_PROVIDER=none: every message is listed as Not sorted")
	} else {
		logf("sorting with %s", j.Name())
	}
	interests := os.Getenv("MAILBRIEF_INTERESTS")
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(budget)*time.Second)
	defer cancel()
	var items []mailbrief.Item
	judged := 0
	// refused is set by the first refused login. Every later call would be
	// refused the same way, so the rest of the run lists its mail as Not
	// sorted without asking, and says why once instead of once per message.
	refused := false
	for i, m := range fresh {
		authed, _ := m.Graph().SenderAuthenticated()
		var v mailbrief.Verdict
		ok := false
		if j != nil && jerr == nil && !refused {
			if ctx.Err() != nil {
				deferred += len(fresh) - i
				logf("MAILBRIEF_BUDGET_SECONDS reached: %d message(s) left for the next run", len(fresh)-i)
				break
			}
			raw, err := j.Judge(ctx, mailbrief.Input(m, authed, interests))
			if err == nil {
				v, err = mailbrief.ParseVerdict(raw)
			}
			if errors.Is(err, modelcall.ErrCredential) {
				refused = true
				logf("FAIL: %s", err)
				logf("FAIL: not calling the model again this run: the %d message(s) left are listed as Not sorted. "+
					"Make a new token (claude setup-token), store it (sudo cti-agent-secrets set CLAUDE_CODE_OAUTH_TOKEN), "+
					"and test it (sudo cti-agent cti-mailbrief --check)", len(fresh)-i)
			} else if err != nil {
				logf("warn: %s not sorted: %s", m.ID, err)
			} else {
				ok = true
				judged++
			}
		}
		items = append(items, mailbrief.Decide(m, authed, l, v, ok))
	}
	logf("sorted %d, not sorted %d", judged, len(items)-judged)

	folder, after := cleanupOn()
	name, problem := "", ""
	if j != nil && jerr == nil {
		name = j.Name()
	}
	if refused {
		problem = "The model refused this box's Claude login, so mail from that point on was not sorted. The fleet's operator needs to renew the token."
		if judged == 0 {
			name = ""
		}
	}
	r := mailbrief.Render(mailbrief.Rollup{Date: now, Items: items, Moved: moves.MovedSince(seen.LastRollup),
		Deferred: deferred, IntakeCut: intake.Truncated, JudgeName: name, ModelProblem: problem, CleanFolder: folder, CleanAfter: after})
	// The footer carries FLEET_ATTRIBUTION (emailkit.Credit), as every fleet email does.
	htmlBody := r.HTML
	subject := r.Subject
	if mode.ToDev {
		subject = "[DEV TEST] " + subject
	}
	if err := writeOut(*out, subject, htmlBody, r.Text); err != nil {
		logf("FAIL: writing the rollup: %s", err)
		return 1
	}
	logf("subject: %s", subject)
	if len(items) == 0 {
		logf("no new mail: the rollup still goes out, so a quiet day is not mistaken for a broken lane")
	}
	if mode.DryRun {
		logf("DRY RUN: nothing sent, nothing recorded; the rollup is in %s", *out)
		return 0
	}

	err = d.send(b, smtpsend.Message{From: self, To: to, Subject: subject, HTML: htmlBody, Text: r.Text, Date: now})
	target := strings.Join(to, ",")
	if err != nil {
		audit.Emit(audit.Event{Action: "bridge.mail.send", Target: target, Outcome: audit.Failure, Detail: "mailbrief rollup"})
		logf("FAIL: sending the rollup: %s", err)
		return 1
	}
	audit.Emit(audit.Event{Action: "bridge.mail.send", Target: target, Outcome: audit.Success, Detail: "mailbrief rollup"})
	logf("sent to %s", target)
	if mode.ToDev {
		logf("test send: nothing recorded")
		return 0
	}

	// Record what this rollup listed. Only sorted messages: a message the
	// model could not sort is listed again tomorrow, and is never a candidate
	// for the cleanup.
	for _, it := range items {
		if !it.Sorted() {
			continue
		}
		seen.Entries[it.ID] = mailbrief.Listed{Listed: now.UTC(), Category: it.Category, From: it.Addr,
			Subject: mailbrief.OneLine(it.Subject, 120), Phishing: it.Phishing}
	}
	seen.LastRollup = now.UTC()
	if err := mailbrief.WriteSeen(seenPath(), seen, now); err != nil {
		logf("FAIL: the rollup went out but could not be recorded (%s): tomorrow's lists these again, and the cleanup moves nothing from it", err)
		return 1
	}
	return 0
}

func runCheck(b mailbrief.Bridge, stdout io.Writer, d deps) int {
	bad := 0
	say := func(ok bool, s string) {
		if ok {
			_, _ = fmt.Fprintln(stdout, "OK:   "+safelog.Line(s))
		} else {
			bad++
			_, _ = fmt.Fprintln(stdout, "FAIL: "+safelog.Line(s))
		}
	}
	if _, err := lists(); err != nil {
		say(false, err.Error())
	} else {
		say(true, "MAILBRIEF_VIP and MAILBRIEF_KNOWN parse")
	}
	if to, err := recipients(false); err != nil {
		say(false, err.Error())
	} else {
		say(true, "the rollup goes to "+strings.Join(to, ", "))
	}
	if j, err := d.judge(); err != nil {
		say(false, err.Error())
	} else if j == nil {
		say(true, "MAILBRIEF_PROVIDER=none: nothing will be sorted")
	} else if err := d.ping(j); errors.Is(err, modelcall.ErrCredential) {
		say(false, j.Name()+": the login was refused ("+err.Error()+"). Make a new token (claude setup-token) and store it (sudo cti-agent-secrets set CLAUDE_CODE_OAUTH_TOKEN)")
	} else if err != nil {
		say(false, j.Name()+": no answer to a test call: "+err.Error())
	} else {
		say(true, j.Name()+" answered a test call")
	}
	if !validAddress(b.User) {
		say(false, "PROTON_BRIDGE_USER is not an email address; the rollup is sent from it")
	}
	if err := d.check(b); err != nil {
		say(false, "Bridge SMTP: "+err.Error())
	} else {
		say(true, "logged in to Bridge SMTP at "+b.SMTPAddr+" (nothing sent)")
	}
	if bad > 0 {
		return 1
	}
	return 0
}

func writeOut(dir, subject, html, text string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for name, body := range map[string]string{"rollup.subject": subject + "\n", "rollup.html": html, "rollup.txt": text} {
		// #nosec G306,G703 -- the runner's own private work directory; 0600.
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// checkRecipients checks the rollup's recipients: MAILBRIEF_TO, every address of
// which must be on MAILBRIEF_ALLOW_TO (or be the operator). No fallback: an
// unset list refuses, naming the setting. (internal/mailer's Lane has the same
// rules; it is not imported here because it reads the company lanes' settings,
// and a command that imports it would be given them.)
func checkRecipients(to, allow, operator string) ([]string, error) {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' })
	}
	allowed := map[string]bool{}
	for _, a := range split(allow) {
		allowed[strings.ToLower(a)] = true
	}
	if len(allowed) == 0 {
		return nil, errors.New("MAILBRIEF_ALLOW_TO is not set, so the rollup will not send: there is no fallback")
	}
	if op := strings.TrimSpace(operator); op != "" {
		allowed[strings.ToLower(op)] = true
	}
	list := split(to)
	if len(list) == 0 {
		return nil, errors.New("MAILBRIEF_TO is not set, so the rollup has no recipients")
	}
	var out []string
	for _, r := range list {
		if !validAddress(r) {
			return nil, fmt.Errorf("MAILBRIEF_TO holds a malformed address: %q", r)
		}
		if !allowed[strings.ToLower(r)] {
			return nil, fmt.Errorf("%s is not on MAILBRIEF_ALLOW_TO: add it there to send to it", r)
		}
		out = append(out, r)
	}
	return out, nil
}

// validAddress reports whether s is one bare email address.
func validAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s && strings.Count(s, "@") == 1
}
