package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/zany2dmax/cti-agent/internal/iocrecheck"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

type recheckOpts struct {
	reports, out, state string
	save                bool
	days, maxLookups    int
}

// recheckFlagsOK: --recheck needs its three paths and sane numbers, and its
// own flags are refused without it. A flag set to its default still counts
// as given when it was typed.
func recheckFlagsOK(fs *flag.FlagSet, on bool, reports, out, state string, days, maxLookups int, asJSON bool) bool {
	typed := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { typed[f.Name] = true })
	if !on {
		for _, n := range []string{"reports", "days", "max-lookups", "out", "state", "save-state"} {
			if typed[n] {
				return false
			}
		}
		return true
	}
	return reports != "" && out != "" && state != "" && !asJSON &&
		days >= 1 && days <= iocrecheck.MaxDays && maxLookups >= 1 && maxLookups <= iocrecheck.MaxLookups
}

func runRecheck(ctx context.Context, src iocrecheck.Source, o recheckOpts, w io.Writer, logf func(string, ...any)) int {
	st, err := iocrecheck.ReadState(o.state)
	if err != nil {
		logf("error  : --state: %v", err)
		return exitErr
	}
	l := iocrecheck.Load(o.reports, o.days, now())
	res, runErr := iocrecheck.Run(ctx, src, l, st, o.days, o.maxLookups, now())
	if err := iocrecheck.WriteJSON(o.out, res); err != nil {
		logf("error  : --out: %v", err)
		return exitErr
	}
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	p("reports: %d of the last %d days (%d without one)", res.Reports, res.Days, res.Missing)
	for _, u := range res.Unreadable {
		p("WARNING: report not used - %s", safelog.LineMax(u, 200))
	}
	if res.Refused > 0 {
		p("WARNING: %d saved value(s) were not exactly an indicator and were not looked up", res.Refused)
	}
	p("lookups: %d of %d indicators%s%s", res.LookedUp, res.Indicators, overCapNote(res), failedNote(res))
	for _, e := range res.Errors {
		p("  error: %s", safelog.LineMax(e, 200))
	}
	// NEW SIGHTING is the line the runner escalates: an indicator on no host
	// before, on one now. RISE is a larger count of one already on our
	// hosts: it is in --out for the brief and is not escalated.
	line := func(what string, s iocrecheck.Sighting) {
		from := ""
		if len(s.Advisories) > 0 {
			a := s.Advisories[0]
			from = fmt.Sprintf(" - from %q (%s)", safelog.LineMax(a.Subject, 100), a.Day)
		}
		p("%s: %s (%s) now on %d host(s), was %d%s", what, safelog.LineMax(s.Value, 253), s.Type, s.Hosts, s.Before, from)
	}
	for _, s := range res.New {
		line("NEW SIGHTING", s)
	}
	for _, s := range res.Rises {
		line("RISE", s)
	}
	p("result : %d new, %d seen since triage in the window%s", len(res.New), len(res.Recent), risesNote(res))
	if runErr != nil {
		logf("error  : %v", runErr)
		return exitErr
	}
	if o.save {
		if err := iocrecheck.WriteJSON(o.state, st); err != nil {
			logf("error  : --state: %v", err)
			return exitErr
		}
	} else {
		p("state  : not saved (no --save-state): the next run will report the same sightings and rises")
	}
	if len(res.New) > 0 {
		return exitNew
	}
	return exitOK
}

func overCapNote(r iocrecheck.Result) string {
	if r.OverCap == 0 {
		return ""
	}
	return fmt.Sprintf(" - %d NOT looked up (over --max-lookups; threat-intel senders' indicators go first, then the newest advisories)", r.OverCap)
}

func risesNote(r iocrecheck.Result) string {
	if len(r.Rises) == 0 {
		return ""
	}
	return fmt.Sprintf(" - %d rise(s) on hosts that already saw the indicator, not escalated", len(r.Rises))
}

func failedNote(r iocrecheck.Result) string {
	if r.Failed == 0 {
		return ""
	}
	return fmt.Sprintf(" - %d FAILED (they read as not seen until a later run works)", r.Failed)
}
