// cti-budget rations the heartbeat's share of a Claude subscription.
//
// The fleet and its operator draw on the same quota, on different machines,
// with no API that reports what is left. So the fleet limits itself and
// leaves the remainder alone.
//
//	cti-budget check                     exit 0 to proceed, 3 to skip
//	cti-budget record --outcome ok       after a beat
//	cti-budget record --exit 1 --output "$err"   let it classify
//	cti-budget status                    what it would do and why
//
// Exit codes are the interface, because the caller is a shell script:
//
//	0  allowed, or the command succeeded
//	1  operational failure (unreadable ledger, bad flags)
//	3  denied - skip this beat. Distinct from 1 so that a skipped beat is
//	   not reported as a broken one; systemd would mark the unit failed and
//	   cti-alert would email about a working brake.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/zany2dmax/cti-agent/internal/budget"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/layout"
)

const (
	exitOK      = 0
	exitFailure = 1
	exitDenied  = 3
	// exitNeedsPerson means the beat failed for a reason no amount of waiting
	// will clear - an exhausted balance. The caller should HOLD and escalate,
	// not fail. Distinct from exitDenied, which is our own brake working.
	exitNeedsPerson = 4
)

func main() {
	// The settings files, for the FLEET_BUDGET_* ceilings. run-checkin
	// sources them in shell, but `sudo cti-agent cti-budget status` did not, so a hand run
	// reported against the shipped defaults instead of the configured ones
	// and could disagree with the heartbeat about whether it was allowed.
	// Here rather than in run(), so the tests stay hermetic.
	fleetenv.Load()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// loadLedger reads the ledger, failing closed when it cannot be read at all.
//
// Load returns an empty ledger plus an error for a corrupt file - recoverable,
// warned about, carried on - but nil plus an error for one it cannot read
// (permissions, I/O). Every caller used the result regardless, so an
// unreadable ledger was a nil-pointer panic in check, and in record would
// have meant overwriting a file we could not read with an empty one.
func loadLedger(s *budget.Store, stderr *os.File) (*budget.Ledger, bool) {
	l, err := s.Load()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cti-budget: %v\n", err)
	}
	if l == nil {
		_, _ = fmt.Fprintf(stderr, "cti-budget: cannot read the ledger at %s - "+
			"refusing to guess; fix its ownership (%s, 0600) or move it aside\n", s.Path, layout.User)
		return nil, false
	}
	return l, true
}

func run(args []string, stdout, stderr *os.File) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: cti-budget <check|record|status> [flags]")
		return exitFailure
	}
	switch args[0] {
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "record":
		return cmdRecord(args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "cti-budget: unknown command %q\n", args[0])
		return exitFailure
	}
}

// storeFromEnv builds the store from the settings (fleet.d/checkin.env), so the ceilings are tunable
// without a rebuild. Every knob has a working default; an operator who sets
// nothing gets the shipped two-hour-cadence budget.
func storeFromEnv() *budget.Store {
	home := os.Getenv("FLEET_HOME")
	if home == "" {
		home = "."
	}
	lim := budget.DefaultLimits()
	lim.Window = envDuration("FLEET_BUDGET_WINDOW_HOURS", lim.Window)
	lim.WindowBeats = envInt("FLEET_BUDGET_WINDOW_BEATS", lim.WindowBeats, maxWindowBeats)
	lim.DailyBeats = envInt("FLEET_BUDGET_DAILY_BEATS", lim.DailyBeats, maxDailyBeats)
	lim.BackoffBase = envDuration("FLEET_BUDGET_BACKOFF_BASE_HOURS", lim.BackoffBase)
	lim.BackoffMax = envDuration("FLEET_BUDGET_BACKOFF_MAX_HOURS", lim.BackoffMax)
	// The ledger holds 48 hours of beats and refuses a cooldown beyond a week,
	// so a longer window or backoff could not be honoured: clamp, and say so.
	if lim.Window > 48*time.Hour {
		_, _ = fmt.Fprintf(os.Stderr, "cti-budget: FLEET_BUDGET_WINDOW_HOURS is capped at 48 (the ledger keeps 48 hours of beats)\n")
		lim.Window = 48 * time.Hour
	}
	if lim.BackoffMax > 7*24*time.Hour {
		_, _ = fmt.Fprintf(os.Stderr, "cti-budget: FLEET_BUDGET_BACKOFF_MAX_HOURS is capped at 168 (a week)\n")
		lim.BackoffMax = 7 * 24 * time.Hour
	}

	path := os.Getenv("FLEET_BUDGET_FILE")
	if path == "" {
		path = filepath.Join(home, "budget.json")
	}
	return budget.NewStore(path, lim)
}

// maxWindowBeats and maxDailyBeats are hard ceilings on the configured
// ceilings. A value such as FLEET_BUDGET_DAILY_BEATS=999999 left the brake
// running but holding nothing (PrimeSec attack vector 10786557). 48 a day is a
// beat every half hour, three times the shipped schedule; anything above it
// is a typo or a disabled brake.
const (
	maxWindowBeats = 24
	maxDailyBeats  = 48
)

func envInt(key string, def, max int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			if n > max {
				_, _ = fmt.Fprintf(os.Stderr, "cti-budget: %s=%d is above the hard ceiling, using %d\n",
					key, n, max)
				return max
			}
			return n
		}
		_, _ = fmt.Fprintf(os.Stderr, "cti-budget: ignoring %s=%q, want a positive integer\n", key, v)
	}
	return def
}

// envDuration takes hours, possibly fractional, because "0.5" is a friendlier
// thing to write in a settings file than a Go duration string.
func envDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			return time.Duration(f * float64(time.Hour))
		}
		_, _ = fmt.Fprintf(os.Stderr, "cti-budget: ignoring %s=%q, want hours as a number\n", key, v)
	}
	return def
}

func cmdCheck(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	quiet := fs.Bool("quiet", false, "print nothing when allowed")
	alertFlag := fs.Bool("print-alert-flag", false,
		"on denial, print 'alert' or 'silent' as the last line, so the caller "+
			"can decide whether to escalate without re-reading the ledger")
	if err := fs.Parse(args); err != nil {
		return exitFailure
	}

	s := storeFromEnv()
	// A corrupt ledger is an empty one plus a warning: failing closed there
	// would stop the heartbeat over a counter. An unreadable one fails.
	l, ok := loadLedger(s, stderr)
	if !ok {
		return exitFailure
	}

	d := s.Check(l)
	if d.Allow {
		if !*quiet {
			_, _ = fmt.Fprintf(stdout, "budget ok: %s\n", d.Reason)
		}
		return exitOK
	}

	_, _ = fmt.Fprintf(stdout, "budget denied: %s\n", d.Reason)
	if !d.RetryAfter.IsZero() {
		_, _ = fmt.Fprintf(stdout, "next attempt viable after %s\n", d.RetryAfter.Format(time.RFC3339))
	}
	if *alertFlag {
		should := s.ShouldAlert(l, d)
		// ShouldAlert mutates the ledger, so it has to be persisted or every
		// denial would alert again.
		if err := s.Save(l); err != nil {
			_, _ = fmt.Fprintf(stderr, "cti-budget: could not persist alert state: %v\n", err)
		}
		// This one write is checked rather than discarded. run-checkin reads
		// the word on stdout to decide whether to raise an alert, so losing it
		// is not a cosmetic failure: an empty read looks exactly like
		// "silent", and the alert that should have fired would not. Everything
		// else this command prints is advisory and the exit code carries the
		// decision, but this line IS the decision.
		// alertWord, not "flag": this function calls flag.NewFlagSet above, and
		// a local named flag shadows the package for the rest of the block.
		alertWord := "silent"
		if should {
			alertWord = "alert"
		}
		if _, err := fmt.Fprintln(stdout, alertWord); err != nil {
			// Report it, but still return exitDenied. run-checkin treats any
			// other non-zero code as "the check itself failed" and fails the
			// unit, so an error code here would turn a working brake into an
			// alert about a broken one over a lost print. run-checkin folds stderr into the
			// text it posts to the board, so the lost flag is visible there.
			_, _ = fmt.Fprintf(stderr,
				"cti-budget: DENIED but could not write the alert flag (%q) to "+
					"stdout: %v - no alert will be raised for this denial\n",
				alertWord, err)
		}
	}
	return exitDenied
}

func cmdRecord(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	outcome := fs.String("outcome", "",
		"ok|ratelimit|error|exhausted; omit to classify from --exit and --output")
	exitCode := fs.Int("exit", 0, "exit status of the claude invocation")
	output := fs.String("output", "", "stderr/stdout of the invocation, used to classify")
	note := fs.String("note", "", "short free-text note stored with the beat")
	if err := fs.Parse(args); err != nil {
		return exitFailure
	}

	var o budget.Outcome
	switch *outcome {
	case "":
		o = budget.Classify(*exitCode, *output)
	case string(budget.OutcomeOK), string(budget.OutcomeRateLimit),
		string(budget.OutcomeError), string(budget.OutcomeExhausted):
		o = budget.Outcome(*outcome)
	default:
		_, _ = fmt.Fprintf(stderr,
			"cti-budget: --outcome must be ok, ratelimit, error or exhausted\n")
		return exitFailure
	}

	s := storeFromEnv()
	l, ok := loadLedger(s, stderr)
	if !ok {
		return exitFailure
	}
	s.Record(l, o, *note)
	if err := s.Save(l); err != nil {
		_, _ = fmt.Fprintf(stderr, "cti-budget: %v\n", err)
		return exitFailure
	}

	_, _ = fmt.Fprintf(stdout, "recorded %s\n", o)
	if !l.CooldownUntil.IsZero() {
		_, _ = fmt.Fprintf(stdout, "cooling off until %s\n", l.CooldownUntil.Format(time.RFC3339))
	}
	if o.NeedsAPerson() {
		// Said on stdout, because this is the sentence that has to reach a
		// human. "Credit balance is too low" in a journal nobody can read is
		// how this went unnoticed for six days.
		_, _ = fmt.Fprintf(stdout,
			"the account is out of credit - waiting will not fix this, "+
				"add credit or repoint CLAUDE_CODE_OAUTH_TOKEN\n")
		return exitNeedsPerson
	}
	return exitOK
}

func cmdStatus(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "machine-readable")
	if err := fs.Parse(args); err != nil {
		return exitFailure
	}

	s := storeFromEnv()
	l, ok := loadLedger(s, stderr)
	if !ok {
		return exitFailure
	}
	d := s.Check(l)

	// Computed once, above the branch: --json is what a monitor reads, and the
	// text output is what a person reads. They must not be able to disagree
	// about whether the fleet is beating.
	now := s.Now()
	cutoff := now.Add(-48 * time.Hour)
	recent := budget.CountSinceAny(l.Beats, cutoff)
	charged := budget.CountCharged(l.Beats, cutoff)
	newest, haveBeats := budget.NewestBeat(l.Beats)
	stale := haveBeats && now.Sub(newest.At) > 6*time.Hour

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"ledger":        s.Path,
			"allow":         d.Allow,
			"reason":        d.Reason,
			"retry_after":   d.RetryAfter,
			"beats_stored":  len(l.Beats),
			"beats_recent":  recent,
			"beats_charged": charged,
			// not_beating is the field to alert on. allow=true says only that
			// the fleet has quota left, which a stopped fleet always does.
			"not_beating": stale || !haveBeats,
			"last_beat": func() any {
				if !haveBeats {
					return nil
				}
				return map[string]any{
					"at":      newest.At,
					"outcome": newest.Outcome,
					"age":     now.Sub(newest.At).Round(time.Minute).String(),
				}
			}(),
			"limits": map[string]any{
				"window_hours": s.Limits.Window.Hours(),
				"window_beats": s.Limits.WindowBeats,
				"daily_beats":  s.Limits.DailyBeats,
			},
		})
		return exitOK
	}

	_, _ = fmt.Fprintf(stdout, "ledger:  %s\n", s.Path)
	_, _ = fmt.Fprintf(stdout, "limits:  %d beats per %s, %d per day\n",
		s.Limits.WindowBeats, s.Limits.Window, s.Limits.DailyBeats)
	// THE OLD LINE HERE WAS A LIE WHEN IT MATTERED MOST.
	//
	// It printed len(l.Beats) as "recorded in the last 48h". Pruning to 48h
	// happens in Save, and Save only runs when a beat is recorded - so a
	// fleet that STOPPED never prunes, and the line reported week-old beats
	// as recent activity. That is the exact moment an operator is asking
	// "is the heartbeat alive?", and it answered yes.
	//
	// Counted from timestamps now, and the age of the newest beat is printed
	// outright, because "last beat 2d ago" is the answer to the question
	// people are actually asking.
	_, _ = fmt.Fprintf(stdout, "beats:   %d stored, %d in the last 48h, %d charged\n",
		len(l.Beats), recent, charged)
	if n := recent - charged; n > 0 {
		_, _ = fmt.Fprintf(stdout,
			"         %d errored without spending quota - check the lanes, not the budget\n", n)
	}
	if haveBeats {
		_, _ = fmt.Fprintf(stdout, "last:    %s (%s ago), outcome %s\n",
			newest.At.Format(time.RFC3339),
			now.Sub(newest.At).Round(time.Minute), newest.Outcome)
		// A heartbeat on a two-hourly timer that has not beaten in six hours
		// is not rationing itself. Say so, rather than leaving it to be
		// inferred from a timestamp next to the word "ready".
		if stale {
			_, _ = fmt.Fprintf(stdout,
				"         NOT BEATING - the timer or the lane is broken, not the budget\n")
		}
	} else {
		_, _ = fmt.Fprintf(stdout, "last:    never - no beat has ever been recorded\n")
	}
	if d.Allow {
		_, _ = fmt.Fprintf(stdout, "state:   ready (%s)\n", d.Reason)
	} else {
		_, _ = fmt.Fprintf(stdout, "state:   holding - %s\n", d.Reason)
	}
	return exitOK
}
