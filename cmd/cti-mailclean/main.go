// cti-mailclean is the mailclean lane: it files away what the daily rollup
// called Junk, once the owner has had time to see it. It moves; it never
// deletes. See internal/mailbrief and internal/imapread/move.go.
//
//	cti-mailclean --dry-run    list what it would move; connect to nothing
//	cti-mailclean --for-real   move it, one message at a time, and record each
//	cti-mailclean --check      log in, open the folder read-only, and ask whether Bridge offers MOVE
//
// # WHAT IT MOVES
//
// Only a message that:
//
//   - a rollup that went out listed as Junk (the seen log, written only by
//     cti-mailbrief, is its only authority), at least MAILCLEAN_WAIT_HOURS ago;
//   - is from a sender not on MAILBRIEF_VIP or MAILBRIEF_KNOWN as they are
//     today (a sender the owner added after the rollup is respected);
//   - is still in PROTON_FOLDER under the same UIDVALIDITY;
//   - the owner has not flagged or answered.
//
// At most MAILCLEAN_MAX a run, into MAILCLEAN_FOLDER, which the owner creates
// in Proton first. Each decision is written to the moves log and the audit
// trail, and the next rollup lists every message moved.
//
// # SETTINGS
//
//   - MAILCLEAN_FOLDER (default "Folders/Fleet-Junk"), MAILCLEAN_MAX (default
//     50), MAILCLEAN_WAIT_HOURS (default 24, at least 12).
//   - MAILBRIEF_VIP, MAILBRIEF_KNOWN: the owner's lists, as the rollup reads them.
//   - The proton lane's PROTON_BRIDGE_* settings and PROTON_FOLDER.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/audit"
	"github.com/zany2dmax/cti-agent/internal/cli"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/layout"
	"github.com/zany2dmax/cti-agent/internal/mailbrief"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

// mover is what a run needs from Bridge, so the tests can stand in.
type mover interface {
	UIDValidity() uint32
	Flags(uid uint32) ([]string, bool, error)
	Move(uid uint32) error
}

type deps struct {
	now   func() time.Time
	open  func(b mailbrief.Bridge, dest string) (mover, func(), error)
	check func(b mailbrief.Bridge) (string, error)
}

func main() {
	fleetenv.Load()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, deps{now: time.Now, open: openBridge, check: checkBridge}))
}

func openBridge(b mailbrief.Bridge, dest string) (mover, func(), error) {
	pin, err := b.Pin()
	if err != nil {
		return nil, nil, err
	}
	c, err := b.IMAP(pin)
	if err != nil {
		return nil, nil, err
	}
	m, err := c.OpenMover(b.Folder, dest)
	if err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	return m, func() { _ = c.Close() }, nil
}

func checkBridge(b mailbrief.Bridge) (string, error) {
	pin, err := b.Pin()
	if err != nil {
		return "", err
	}
	c, err := b.IMAP(pin)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	mb, err := c.Examine(b.Folder)
	if err != nil {
		return "", err
	}
	ok, err := c.Capable("MOVE")
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("this Bridge does not offer IMAP MOVE, so nothing can be moved")
	}
	return fmt.Sprintf("logged in to Bridge; %s holds %d message(s), opened read-only; Bridge offers MOVE", b.Folder, mb.Exists), nil
}

func stateDir() string {
	return filepath.Join(mailbrief.Env("FLEET_HOME", layout.StateDir), "state")
}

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

func hasFlag(flags []string, want string) bool {
	for _, f := range flags {
		if strings.EqualFold(f, want) {
			return true
		}
	}
	return false
}

func run(args []string, stdout, stderr io.Writer, d deps) int {
	logf := func(format string, a ...any) {
		_, _ = fmt.Fprintln(stderr, "[mailclean] "+safelog.LineMax(fmt.Sprintf(format, a...), 4000))
	}
	fs := flag.NewFlagSet("cti-mailclean", flag.ContinueOnError)
	fs.SetOutput(stderr)
	check := fs.Bool("check", false, "log in, open the folder read-only and ask whether Bridge offers MOVE; move nothing")
	dry := fs.Bool("dry-run", false, "list what would be moved; connect to nothing")
	real := fs.Bool("for-real", false, "move it and record each move")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "usage: cti-mailclean (--dry-run | --for-real) | cti-mailclean --check")
		return 2
	}
	b := mailbrief.LoadBridge()
	if *check {
		msg, err := d.check(b)
		if err != nil {
			_, _ = fmt.Fprintf(stdout, "FAIL: %s\n", safelog.Line(err.Error()))
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "OK: %s\n", safelog.Line(msg))
		return 0
	}
	mode, msg := cli.Resolve("cti-mailclean", *dry, *real, false, false, cli.Words{
		DryRun: "list what would be moved; connect to nothing", ForReal: "move it into MAILCLEAN_FOLDER"})
	if msg != "" {
		_, _ = fmt.Fprintln(stderr, msg)
		return 2
	}
	now := d.now()
	dest := mailbrief.Env("MAILCLEAN_FOLDER", "Folders/Fleet-Junk")
	maxN, err := intSetting("MAILCLEAN_MAX", 50, 1, 500)
	if err == nil {
		var h int
		h, err = intSetting("MAILCLEAN_WAIT_HOURS", 24, 12, 24*14)
		if err == nil {
			err = runMoves(mode.DryRun, b, dest, maxN, time.Duration(h)*time.Hour, now, d, logf)
		}
	}
	if err != nil {
		logf("FAIL: %s", err)
		return 1
	}
	return 0
}

func runMoves(dry bool, b mailbrief.Bridge, dest string, maxN int, wait time.Duration, now time.Time, d deps, logf func(string, ...any)) error {
	vip, err := mailbrief.ParseList("MAILBRIEF_VIP", os.Getenv("MAILBRIEF_VIP"))
	if err != nil {
		return err
	}
	known, err := mailbrief.ParseList("MAILBRIEF_KNOWN", os.Getenv("MAILBRIEF_KNOWN"))
	if err != nil {
		return err
	}
	seenPath := filepath.Join(stateDir(), "mailbrief-seen.json")
	movesPath := filepath.Join(stateDir(), "mailclean-moves.json")
	// Both logs fail closed: without them there is no knowing what the owner saw.
	seen, err := mailbrief.ReadSeen(seenPath, now)
	if err != nil {
		return fmt.Errorf("the seen log is unreadable (%v): nothing is moved", err)
	}
	moves, err := mailbrief.ReadMoves(movesPath, now)
	if err != nil {
		return fmt.Errorf("the moves log is unreadable (%v): nothing is moved", err)
	}
	cands := mailbrief.Candidates(seen, moves, mailbrief.Lists{VIP: vip, Known: known}, wait, maxN, now)
	if len(cands) == 0 {
		logf("nothing to move: no message the rollup listed as Junk at least %s ago is waiting", wait)
		return nil
	}
	if dry {
		for _, c := range cands {
			logf("would move %s from %s: %s", c.ID, c.Listed.From, c.Listed.Subject)
		}
		logf("DRY RUN: %d message(s) would be moved to %s unless flagged or answered by then; nothing was moved", len(cands), dest)
		return nil
	}

	m, closeFn, err := d.open(b, dest)
	if err != nil {
		audit.Emit(audit.Event{Action: "bridge.mail.move", Target: dest, Outcome: audit.Failure, Detail: "could not open the folder"})
		return err
	}
	defer closeFn()
	record := func(c mailbrief.Candidate, outcome, why string) {
		moves.Entries[c.ID] = mailbrief.Move{At: now.UTC(), Outcome: outcome, Why: why, Folder: dest,
			From: c.Listed.From, Subject: c.Listed.Subject}
	}
	moved, kept, gone := 0, 0, 0
	var runErr error
	for _, c := range cands {
		if c.UIDValidity != m.UIDValidity() {
			// The folder's UIDs were renumbered: this UID may be another message.
			record(c, mailbrief.Kept, "the folder was renumbered since the rollup")
			kept++
			continue
		}
		flags, found, err := m.Flags(c.UID)
		if err != nil {
			runErr = err
			break
		}
		if !found {
			record(c, mailbrief.Gone, "no longer in the folder")
			gone++
			continue
		}
		if hasFlag(flags, `\Flagged`) || hasFlag(flags, `\Answered`) {
			record(c, mailbrief.Kept, "you flagged or answered it")
			kept++
			continue
		}
		if err := m.Move(c.UID); err != nil {
			audit.Emit(audit.Event{Action: "bridge.mail.move", Target: dest, Outcome: audit.Failure, Detail: c.ID})
			runErr = err
			break
		}
		audit.Emit(audit.Event{Action: "bridge.mail.move", Target: dest, Outcome: audit.Success, Detail: c.ID})
		record(c, mailbrief.Moved, "")
		moved++
	}
	if err := mailbrief.WriteMoves(movesPath, moves, now); err != nil {
		return fmt.Errorf("moved %d but could not record them (%v); the next rollup will not list them", moved, err)
	}
	logf("moved %d to %s; kept %d (flagged, answered or renumbered); %d already gone", moved, dest, kept, gone)
	return runErr
}
