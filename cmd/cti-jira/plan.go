package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/jira"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

// WHAT A RUN WILL DO TO AN EXISTING TICKET, DECIDED IN ONE PLACE.
//
// updateExisting acts on this and a dry run prints it. They used to be
// separate: the dry run said "would be re-checked - 340 host(s) now" and
// nothing about whether IT would hear about it, so the one question a preview
// exists to answer - is anybody getting a comment tomorrow? - was left to the
// reader to work out from host counts. A preview that re-implemented the
// decision would be worse than none the first time the two disagreed, so
// both call planUpdate and nothing else decides.

type updateKind int

const (
	// planClosedNoted: closed, still detected, and already said so once.
	planClosedNoted updateKind = iota
	// planClosedComment: closed, still detected, first time - say it once.
	planClosedComment
	// planRecordOnly: no material change; state is refreshed, no comment.
	planRecordOnly
	// planComment: material drift - spread, a new QID, or reaching zero.
	planComment
)

type updatePlan struct {
	kind  updateKind
	drift jira.Drift
	// notedAt is when closed-but-detected was last said, for planClosedNoted.
	notedAt time.Time
}

// planUpdate decides, from the stored state and the scanner's answer, what
// updateExisting is about to do. Pure: no Jira, no scanner.
func planUpdate(issue jira.Issue, prev *jira.ExposureState, f jira.Finding, now time.Time) updatePlan {
	// A CLOSED ticket with live detections is a human question, not an
	// automation one. Somebody closed it deliberately - exception,
	// compensating control, a replacement ticket - and software that reverses
	// that every night is software that gets switched off. Say it once.
	if issue.IsDone() && f.Count() > 0 {
		if prev != nil && !prev.ClosedButDetectedAt.IsZero() {
			return updatePlan{kind: planClosedNoted, notedAt: prev.ClosedButDetectedAt}
		}
		return updatePlan{kind: planClosedComment}
	}
	d := jira.DiffExposure(prev, f, now)
	if !d.Material() {
		return updatePlan{kind: planRecordOnly, drift: d}
	}
	return updatePlan{kind: planComment, drift: d}
}

// saysNoHostsLeft reports that the plan is a comment telling IT the ticket has
// no hosts now: no detections remain, or none of its hosts are in scope any
// more. Both end in "close this ticket" (see scopeLooksWrong).
func (p updatePlan) saysNoHostsLeft() bool {
	d := p.drift
	return p.kind == planComment && d.CountAfter == 0 && d.CountBefore > 0 && (d.Resolved || d.Rescoped)
}

// describe says what the plan means for the people on the ticket, in the
// words a preview needs: whether there will be a comment, and why.
func (p updatePlan) describe(f jira.Finding) string {
	d := p.drift
	switch p.kind {
	case planClosedNoted:
		return fmt.Sprintf("closed, still detected on %d host(s) - already noted on %s, no comment",
			f.Count(), p.notedAt.Format("2006-01-02"))
	case planClosedComment:
		return fmt.Sprintf("WOULD COMMENT ONCE: closed, but the scanner still sees it on %d host(s)",
			f.Count())
	case planRecordOnly:
		if d.Rescoped {
			return fmt.Sprintf("host scope changed (now %s), no hosts before or after - re-based, no comment",
				scopeWords(f.Scope))
		}
		if d.Held {
			return fmt.Sprintf("%d host(s) not yet reported - held for the weekly comment, due %s",
				len(d.NewHosts), d.NextReportAt.Format("2006-01-02"))
		}
		if d.FirstLook {
			return fmt.Sprintf("no stored state yet - would record %d host(s), no comment",
				f.Count())
		}
		if d.CountAfter < d.CountBefore {
			return fmt.Sprintf("shrank %d -> %d host(s) since the last report - no comment",
				d.CountBefore, d.CountAfter)
		}
		return fmt.Sprintf("no change since the last report (%d host(s)) - no comment", d.CountAfter)
	}
	if d.Rescoped && d.CountAfter > 0 {
		return fmt.Sprintf("WOULD COMMENT ONCE: recounted on %s - %d -> %d host(s), corrected list attached, title updated",
			scopeWords(f.Scope), d.CountBefore, d.CountAfter)
	}
	if d.Rescoped {
		return fmt.Sprintf("WOULD COMMENT ONCE: none of the %d host(s) are in the new scope (%s) - "+
			"a change of scope, not a fix", d.CountBefore, scopeWords(f.Scope))
	}
	if d.Resolved {
		return fmt.Sprintf("WOULD COMMENT: no detections remain (was %d) - this ticket can be closed",
			d.CountBefore)
	}
	// "Grew" only when the count did. A new QID on the same machines, or one
	// machine swapped for another, is material without being growth, and
	// "grew 1 -> 1" would be read as a mistake.
	var parts []string
	switch {
	case d.CountAfter > d.CountBefore:
		p := fmt.Sprintf("grew %d -> %d host(s)", d.CountBefore, d.CountAfter)
		if n := len(d.NewHosts); n > 0 {
			p += fmt.Sprintf(", %d new host(s)", n)
		}
		parts = append(parts, p)
	case len(d.NewHosts) > 0:
		parts = append(parts, fmt.Sprintf("%d new host(s), %d -> %d overall",
			len(d.NewHosts), d.CountBefore, d.CountAfter))
	}
	if n := len(d.NewQIDs); n > 0 {
		parts = append(parts, fmt.Sprintf("%d new QID(s) on %d host(s)", n, d.CountAfter))
	}
	return "WOULD COMMENT: " + strings.Join(parts, ", ")
}

// storedState reads a ticket's exposure property. A malformed or unreadable
// one is reported and treated as absent: it costs one comparison and must not
// kill the run.
//
// The state names the CVE it was written for. A ticket whose label was changed
// to another CVE (by anyone who can edit labels) still carries the old CVE's
// state; diffing the new CVE's findings against it would read a different
// vulnerability's host list as this one's, and could post "no detections remain"
// for a live exposure. State for a different CVE is treated as absent.
func storedState(ctx context.Context, c *jira.Client, key, cve string) (*jira.ExposureState, bool) {
	var prev jira.ExposureState
	found, err := c.GetProperty(ctx, key, jira.PropertyKey, &prev)
	if err != nil {
		logf("WARNING: %s", safelog.Line(err.Error()))
	}
	if !found {
		return nil, false
	}
	if prev.CVE != "" && !strings.EqualFold(prev.CVE, cve) {
		logf("WARNING: %s holds state for %s but is being updated for %s (a changed label?) - the stored state is ignored",
			safelog.Line(key), safelog.Line(prev.CVE), safelog.Line(cve))
		return nil, false
	}
	return &prev, true
}

// previewUpdate is the dry run's half: read the stored state, decide, say.
// Reads only - the property GET is the one Jira call it makes.
func previewUpdate(ctx context.Context, c *jira.Client, issue jira.Issue,
	f jira.Finding, now time.Time) string {
	prev, _ := storedState(ctx, c, issue.Key, f.CVE)
	return previewPlan(ctx, c, issue, prev, planUpdate(issue, prev, f, now), f)
}

// previewPlan says what a plan already made would do. The follow-up plans
// every ticket before it writes to any, and previews from those plans.
func previewPlan(ctx context.Context, c *jira.Client, issue jira.Issue,
	prev *jira.ExposureState, plan updatePlan, f jira.Finding) string {
	s := plan.describe(f)
	tier, why := jira.CVETier(f)
	if r := raiseIfDue(ctx, c, prio, issue, tier, why, false); r != "" {
		s += "; " + r
	}
	if plan.kind == planComment {
		if title, _ := jira.Retitle(issue.Fields.Summary, prev, f); title != "" {
			s += "; WOULD RETITLE: " + safelog.Line(title)
		}
	}
	return s
}

// scopeWords names a host scope in a preview line; empty is every host.
func scopeWords(scope string) string {
	if scope == "" {
		return "every host"
	}
	return scope
}
