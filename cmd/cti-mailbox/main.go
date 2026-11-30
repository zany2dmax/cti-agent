// cti-mailbox tidies the shared CTI mailbox once a day.
//
// Mail a lane owns and has read goes to Archive: CTI advisories the digest
// took a CVE from, Qualys WAS notifications the application-security weekly
// reported on, and supplier requests the supplier-request lane dismissed as not
// critical or filed a Kanban item for. Automatic replies go to Deleted Items, read or not. Anything
// else is left exactly where it is, and counted - until it is MAILBOX_STALE_DAYS
// old, when the sweep moves it to the Unhandled folder (see sweep).
//
//	cti-mailbox --dry-run       show what would happen, move nothing
//	cti-mailbox --for-real      move the mail the plan lists
//	cti-mailbox --json out.json record the plan for later inspection
//
// # THIS IS THE ONLY THING IN THE FLEET THAT MODIFIES THE MAILBOX
//
// Everything else reads mail or sends it. This moves other people's mail, on a
// timer, with nobody watching, which makes it the piece with the most room to
// do quiet damage. Three properties follow from that, and none of them is
// optional:
//
// IT HAS TO BE TOLD HOW TO RUN, LIKE EVERY COMMAND THAT CHANGES SOMETHING.
// --dry-run shows the plan and moves nothing; --for-real moves the mail; with
// neither it prints usage and exits 2 (internal/cli). There is no default: it
// used to rehearse unless told --for-real while every other lane acted unless
// told --dry-run, and the command an operator typed from habit did the
// opposite of what they meant.
//
// NOTHING HERE CAN PERMANENTLY DELETE. internal/graph offers move-to-folder
// and nothing else; Graph's DELETE and purge endpoints are not implemented.
// "Delete" means Deleted Items, which is recoverable, and emptying that folder
// is a person's job.
//
// IT ARCHIVES NOTHING ON A DAY NOTHING WAS PROCESSED. The operator's rule is
// "only after the digest has read the mailbox". A day where the agent read
// nothing but automatic replies - because it broke, because a credential
// expired - is a day where nothing should be filed away. A day with no CVE is
// not such a day (see mailbox.ProcessedToday): that gate used to hold every
// archive on every quiet day. Automatic replies
// are still deleted (since 1.3.2): that needs no fleet health, and skipping
// whole days is how out-of-office replies piled up in the inbox.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/cli"
	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/graph"
	"github.com/zany2dmax/cti-agent/internal/mailbox"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/sanitize"
)

const (
	exitOK      = 0
	exitFailure = 1
)

// Inside a heartbeat the output is cleaned before the model reads it (it names
// the subjects of other people's mail): see internal/sanitize.
func main() { os.Exit(sanitize.Run("cti-mailbox", run)) }

func run() int {
	dryRun := flag.Bool("dry-run", false,
		"show what would be moved and move nothing")
	realRun := flag.Bool("for-real", false,
		"move the messages the plan lists")
	jsonOut := flag.String("json", "",
		"write the plan here, so what happened can be checked afterwards")
	backlog := flag.Int("backlog-threshold", 25,
		"report when this many inbox messages have no processing record. "+
			"A growing backlog is what 'the agent stopped reading the mailbox' "+
			"looks like from outside")
	neverReadAge := flag.Duration("never-read-age", 7*24*time.Hour,
		"print a NEVER-READ line when mail no lane has read has been in the inbox this long; "+
			"the runner escalates it once a week")
	timeout := flag.Duration("timeout", 2*time.Minute, "overall Graph timeout")
	lookback := flag.Duration("lookback", 0,
		"how far back to look this run, e.g. 720h for a one-off sweep of old "+
			"auto-replies; 0 means MAILBOX_LOOKBACK_HOURS. Archiving still needs "+
			"a processing record, and records expire after 14 days")
	flag.Parse()
	// No default: it moves other people's mail, so it is told how.
	mode, msg := cli.Resolve("cti-mailbox", *dryRun, *realRun, false, false, cli.Words{
		DryRun: "show the plan and move nothing", ForReal: "move the mail the plan lists"})
	if msg != "" {
		fmt.Fprintln(os.Stderr, msg)
		return 2
	}
	forReal := mode.ForReal

	// The settings files, for a run by hand. The cti-agent wrapper names them
	// in FLEET_ENV_FILES but does not source them, so without this every
	// setting reads as missing even though it is sitting in the file the
	// wrapper just pointed at.
	fleetenv.Load()

	// Graph only. This lane reads the inbox and moves messages; it never asks
	// the scanner anything, so demanding Qualys credentials would fail a run
	// for settings it has no use for.
	cfg, err := config.LoadGraphOnly()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cti-mailbox: config: %s\n", safelog.Line(err.Error()))
		fmt.Fprintf(os.Stderr, "cti-mailbox: settings read: %s\n", safelog.Line(fleetenv.Sources()))
		return exitFailure
	}

	logPath := mailbox.LogPath()
	if logPath == "" {
		fmt.Fprintln(os.Stderr,
			"cti-mailbox: FLEET_HOME is not set, so there is no processed-message "+
				"log to check against. Refusing to touch the mailbox - this lane "+
				"has no way to tell a processed advisory from an unread one.")
		return exitFailure
	}
	store := mailbox.NewStore(logPath)
	l, err := store.Load()
	if err != nil {
		// A corrupt log is a hard stop, not a warning. Continuing would mean
		// acting on a partial set of message IDs, and the failure mode of
		// "some of the log parsed" is silently moving the wrong things.
		fmt.Fprintf(os.Stderr, "cti-mailbox: %s\n", safelog.Line(err.Error()))
		fmt.Fprintln(os.Stderr,
			"cti-mailbox: refusing to act on a processed-message log that does "+
				"not parse. Delete it and let the next digest rebuild it; the "+
				"inbox will simply not be tidied until then.")
		return exitFailure
	}

	// The lanes that own mail of their own. Missing is normal (the lane has
	// not run yet, or is not installed); corrupt is the same hard stop as the
	// digest's log, for the same reason.
	var owned []*mailbox.Log
	for _, owner := range []string{mailbox.OwnerAppScan, mailbox.OwnerVMScan, mailbox.OwnerSupplier} {
		p := mailbox.OwnerLogPath(owner)
		ol, err := mailbox.NewStore(p).Load()
		if err != nil {
			fmt.Fprintf(os.Stderr, "cti-mailbox: %s\n", safelog.Line(err.Error()))
			fmt.Fprintf(os.Stderr, "cti-mailbox: refusing to act on a %s log that "+
				"does not parse. Delete it; that lane's mail will simply not be "+
				"archived until its next run rebuilds it.\n", owner)
			return exitFailure
		}
		owned = append(owned, ol)
	}

	loc := timezone()
	ok, todayCount := l.ProcessedToday(time.Now(), loc)
	hold := ""
	if !ok {
		hold = "the digest has read no mail today, so nothing is filed " +
			"away - the fleet may not be reading the mailbox"
		fmt.Printf("The digest has read no mail today (%s): archiving "+
			"nothing, deleting automatic replies only.\n",
			time.Now().In(loc).Format("2006-01-02"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	// A WIDER window than the agent uses, on purpose.
	//
	// These two used to share GRAPH_LOOKBACK_HOURS, and 24h for both made the
	// window exactly the interval between runs. A message arriving in the hour
	// before the cleanup fires is processed later that day, and by the next
	// run it has already fallen out of a 24h window - so it is never archived,
	// ever. The lane looked like it "sometimes missed some".
	//
	// MAILBOX_LOOKBACK_HOURS defaults to 336 (14 days, the processed log's
	// retention) since 1.3.2, so a weekly lane's mail is still in view.
	now := time.Now()
	window := cfg.MailboxLookback
	if *lookback != 0 {
		// Validated: auto-reply deletion needs no processing record, so a
		// typo'd window (168000h) would sweep years of mailbox.
		if err := config.ValidateLookback(*lookback); err != nil {
			fmt.Fprintf(os.Stderr, "cti-mailbox: --lookback: %s\n", safelog.Line(err.Error()))
			return exitFailure
		}
		window = *lookback
	}
	since := now.Add(-window)
	g := graph.New(cfg.TenantID, cfg.ClientID, cfg.ClientSecret)
	// HTML, for the quarantine digests: their list of held messages is a table,
	// and Graph's text rendering of a table cannot be parsed reliably.
	msgs, err := g.RecentMessagesHTML(ctx, cfg.GraphMailbox, cfg.GraphFolder, since)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cti-mailbox: reading %s: %s\n",
			safelog.Line(cfg.GraphMailbox), safelog.Line(err.Error()))
		return exitFailure
	}

	digestSenders := splitList(cfg.MailboxDigestSenders)
	feedSenders := splitList(cfg.MailboxFeedSenders)
	candidates := make([]mailbox.Candidate, 0, len(msgs))
	for _, m := range msgs {
		candidates = append(candidates, mailbox.Candidate{
			ID: m.ID, Subject: m.Subject,
			Received: m.ReceivedDateTime, AutoReply: m.IsAutoReply(),
			// SelfVerified, not SelfSent: archiving is an action taken on
			// the strength of "we sent this", so it needs the signature, not
			// a From address or a header any sender could add.
			SelfSent:         m.SelfVerified,
			SenderUnverified: senderUnverified(m),
			QuarantineDigest: mailbox.QuarantineDigest(m.From, m.Subject, digestSenders),
			Flagged:          m.Flagged,
		})
		if c := &candidates[len(candidates)-1]; c.QuarantineDigest {
			held := mailbox.ParseDigest(m.BodyHTML)
			c.DigestRows = len(held)
			c.HeldForFleet = mailbox.HeldForFleet(held, feedSenders)
			// Told once: a digest that arrived since the last daily run. It
			// stays in the inbox for DigestKeep with the reason in the plan,
			// but the alert is not repeated every morning.
			if c.HeldForFleet != "" && c.Received.After(now.Add(-24*time.Hour)) {
				fmt.Printf("QUARANTINE: the mail filter is holding mail the fleet reads: %s. "+
					"Release it in the quarantine portal; the fleet never releases mail itself.\n",
					safelog.Line(c.HeldForFleet))
			}
		}
	}
	plan := mailbox.PlanWith(candidates, mailbox.Merge(now, l.Index(), owned...),
		mailbox.Options{Now: now, MinAge: cfg.MailboxMinAge, SelfMinAge: cfg.MailboxSelfMinAge,
			HoldArchive:  hold,
			SubjectGrace: cfg.GraphLookback})
	counts := mailbox.Summarise(plan)

	// State the window and the grace. "Why was that not archived?" should be
	// answerable from the output rather than from the settings files, and the answer
	// is almost always one of these two numbers.
	fmt.Printf("  window %s, archive grace %s, own-report grace %s\n",
		window, cfg.MailboxMinAge, cfg.MailboxSelfMinAge)
	fmt.Printf("%s: %d message(s) in the window; %d read by the digest today\n",
		cfg.GraphMailbox, len(candidates), todayCount)
	// The leave count is split, because its two halves mean opposite things:
	// mail the agent read and is not responsible for is a security team's
	// ordinary inbox, while mail it never read is the number that indicates a
	// fault. One figure covering both told the operator nothing.
	fmt.Printf("  archive %d   delete %d   leave %d (%d never read, %d not CTI mail)\n",
		counts.Archive, counts.Delete, counts.Leave,
		counts.Unread, counts.Leave-counts.Unread)
	if !forReal {
		fmt.Println("  DRY RUN - nothing was moved. Run again without --dry-run to apply.")
	}

	var moved, failed int
	for i := range plan {
		d := &plan[i]
		// safelog.LineMax, not a bare truncate. d.Subject is the subject line
		// of somebody else's mail: attacker-controlled, because anyone can
		// send to a published security address. This lane prints it to the
		// journal on a timer with nobody watching, so a newline in a subject
		// would forge a journal record in the log an operator reads to find
		// out what this lane did with their mail - and this is the lane that
		// MOVES mail. The ingest lane was defended against exactly this while
		// this one was not; writing the threat model down is what found it.
		line := fmt.Sprintf("  %-7s %s  (%s)",
			d.Action, safelog.LineMax(d.Subject, 60), d.Reason)
		if d.Action == mailbox.ActionLeave || !forReal {
			fmt.Println(line)
			continue
		}
		dest := graph.FolderArchive
		if d.Action == mailbox.ActionDelete {
			dest = graph.FolderDeletedItems
		}
		newID, err := g.MoveMessage(ctx, cfg.GraphMailbox, d.ID, dest)
		if err != nil {
			failed++
			fmt.Printf("%s -> FAILED: %s\n", line, safelog.Line(err.Error()))
			continue
		}
		moved++
		fmt.Printf("%s -> moved (new id %s)\n", line, safelog.LineMax(newID, 16))
	}

	if note := mailbox.BacklogNote(counts, *backlog); note != "" {
		fmt.Fprintf(os.Stderr, "cti-mailbox: %s\n", note)
	}

	// What stayed, and why: one line the runner keeps for the weekly summary.
	left := mailbox.Left(plan, now, *neverReadAge)
	fmt.Println(left.Line(*neverReadAge))
	if left.NeverReadOld > 0 {
		fmt.Printf("NEVER-READ: %d message(s) no lane has read have been in the inbox over %s "+
			"(oldest %s) - the digest may have stopped reading the mailbox, or they arrived "+
			"outside its window\n", left.NeverReadOld, *neverReadAge,
			left.Oldest.Round(time.Hour))
	}

	stale, sMoved, sFailed := sweep(ctx, g, cfg, now, window, forReal)
	failed += sFailed

	if *jsonOut != "" {
		writePlan(*jsonOut, cfg.GraphMailbox, plan, counts, forReal, moved, failed, stale, left)
	}

	if forReal {
		fmt.Printf("moved %d, swept %d, failed %d, left %d\n", moved, sMoved, failed, counts.Leave)
	}
	// A failed move is a real failure: the permission may be missing, and a
	// lane that reports success while moving nothing is the thing this whole
	// codebase keeps tripping over.
	if failed > 0 {
		return exitFailure
	}
	return exitOK
}

func timezone() *time.Location {
	if tz := os.Getenv("FLEET_TIMEZONE"); tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			return loc
		}
		fmt.Fprintf(os.Stderr,
			"cti-mailbox: FLEET_TIMEZONE=%q is not a known zone, using local\n", tz)
	}
	return time.Local
}

// staleMailbox is the part of the Graph client the sweep uses, so a test can
// stand in for the mailbox.
type staleMailbox interface {
	OldMessages(ctx context.Context, mailbox, folder string, before time.Time, max int) ([]graph.OldMessage, error)
	FindChildFolder(ctx context.Context, mailbox, parent, name string) (graph.ChildFolder, bool, error)
	CreateChildFolder(ctx context.Context, mailbox, parent, name string) (graph.ChildFolder, error)
	MoveToChildFolder(ctx context.Context, mailbox, messageID string, dest graph.ChildFolder) (string, error)
}

// sweep moves inbox mail older than MAILBOX_STALE_DAYS - past every lane's
// window and past this run's - into MAILBOX_STALE_FOLDER, except what a
// person flagged. It prints a STALE line for the runner either way.
//
// The cutoff is the stale age or this run's window, whichever is further
// back, so a message the daily plan above just decided about is never also
// swept (a --lookback 720h catch-up pushes the sweep back with it).
func sweep(ctx context.Context, g staleMailbox, cfg config.Config, now time.Time,
	window time.Duration, forReal bool) (plan []mailbox.Decision, moved, failed int) {
	if cfg.MailboxStaleAge <= 0 {
		fmt.Println("STALE: off (MAILBOX_STALE_DAYS=0)")
		return nil, 0, 0
	}
	age := cfg.MailboxStaleAge
	if window > age {
		age = window
	}
	old, err := g.OldMessages(ctx, cfg.GraphMailbox, cfg.GraphFolder, now.Add(-age), cfg.MailboxStaleMax)
	if err != nil {
		fmt.Printf("STALE: failed - reading mail older than %s: %s\n", age, safelog.Line(err.Error()))
		return nil, 0, 1
	}
	cands := make([]mailbox.StaleCandidate, 0, len(old))
	for _, m := range old {
		cands = append(cands, mailbox.StaleCandidate{ID: m.ID, Subject: m.Subject,
			Received: m.ReceivedDateTime, Flagged: m.Flagged})
	}
	plan = mailbox.PlanStale(cands, now, age, cfg.MailboxStaleFolder)
	var toMove, flagged int
	for _, d := range plan {
		if d.Action == mailbox.ActionUnhandled {
			toMove++
		} else {
			flagged++
		}
	}
	more := ""
	if len(old) == cfg.MailboxStaleMax {
		more = fmt.Sprintf(" (the cap of %d - more remain; the next run carries on)", cfg.MailboxStaleMax)
	}
	fmt.Printf("  stale sweep: %d message(s) older than %s, %d to %s, %d flagged and left%s\n",
		len(plan), age, toMove, cfg.MailboxStaleFolder, flagged, more)

	var dest graph.ChildFolder
	if toMove > 0 {
		f, ok, err := g.FindChildFolder(ctx, cfg.GraphMailbox, cfg.GraphFolder, cfg.MailboxStaleFolder)
		switch {
		case err != nil:
			fmt.Printf("STALE: failed - looking for the %s folder: %s\n",
				safelog.Line(cfg.MailboxStaleFolder), safelog.Line(err.Error()))
			return plan, 0, 1
		case !ok && !forReal:
			fmt.Printf("  the %s folder does not exist yet; a real run creates it under %s\n",
				safelog.Line(cfg.MailboxStaleFolder), safelog.Line(cfg.GraphFolder))
		case !ok:
			if f, err = g.CreateChildFolder(ctx, cfg.GraphMailbox, cfg.GraphFolder, cfg.MailboxStaleFolder); err != nil {
				fmt.Printf("STALE: failed - creating the %s folder: %s\n",
					safelog.Line(cfg.MailboxStaleFolder), safelog.Line(err.Error()))
				return plan, 0, 1
			}
			fmt.Printf("  created the %s folder under %s\n",
				safelog.Line(cfg.MailboxStaleFolder), safelog.Line(cfg.GraphFolder))
		}
		dest = f
	}

	for _, d := range plan {
		line := fmt.Sprintf("  %-9s %s  (%s)", d.Action, safelog.LineMax(d.Subject, 60), d.Reason)
		if d.Action != mailbox.ActionUnhandled || !forReal {
			fmt.Println(line)
			continue
		}
		newID, err := g.MoveToChildFolder(ctx, cfg.GraphMailbox, d.ID, dest)
		if err != nil {
			failed++
			fmt.Printf("%s -> FAILED: %s\n", line, safelog.Line(err.Error()))
			continue
		}
		moved++
		fmt.Printf("%s -> moved (new id %s)\n", line, safelog.LineMax(newID, 16))
	}
	if forReal {
		fmt.Printf("STALE: moved=%d flagged=%d failed=%d folder=%s\n", moved, flagged, failed,
			safelog.Line(cfg.MailboxStaleFolder))
	} else {
		fmt.Printf("STALE: would-move=%d flagged=%d folder=%s\n", toMove, flagged,
			safelog.Line(cfg.MailboxStaleFolder))
	}
	return plan, moved, failed
}

func writePlan(path, mbox string, plan []mailbox.Decision, counts mailbox.Counts,
	forReal bool, moved, failed int, stale []mailbox.Decision, left mailbox.LeftSummary) {
	// #nosec G304 -- operator-supplied --json path; 0o600 because the plan
	// carries subject lines from a security mailbox.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cti-mailbox: %s\n", safelog.Line(err.Error()))
		return
	}
	defer func() { _ = f.Close() }()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{
		"mailbox": mbox, "at": time.Now().Format(time.RFC3339),
		"applied": forReal, "moved": moved, "failed": failed,
		"counts": counts, "plan": plan,
		"stale": stale, "left": left.ByWhy, "neverReadOld": left.NeverReadOld,
	})
}

// splitList parses a comma-separated settings list, dropping empties.
func splitList(s string) []string {
	var out []string
	for _, a := range strings.Split(s, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// senderUnverified is true when the receiving server did not authenticate the
// message's sender and it is not internal mail. The auto-reply markers a
// message carries are only believed from a verified sender (see
// mailbox.Candidate.SenderUnverified).
func senderUnverified(m graph.Message) bool {
	if m.Internal() {
		return false
	}
	ok, _ := m.SenderAuthenticated()
	return !ok
}
