package jira

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TICKET PRIORITY FOLLOWS THE FINDING
//
// Every fleet ticket used to land on the project's default priority, which
// in CR is "Normal (Low)" - a CVE on CISA KEV included. Now each lane works
// out one of four fleet tiers from what it knows about the finding, and the
// JIRA_PRIORITY_* settings turn the tier into the name the project's scheme
// uses. Code never knows a priority NAME: CR's lowest is "Normal (Low)",
// Jira's default scheme says "Low", a JSM desk may say something else.
//
// Two rules hold everywhere:
//
//   - Priority never costs a ticket. A tier with no name set is filed with no
//     priority (the project default, as before), and a create Jira refuses
//     because of the priority field is filed again without it (CreateIssue).
//   - The fleet only ever RAISES a priority, and only one it set itself
//     (PlanRaise). Lowering in error hides real risk; raising in error costs
//     a look. A priority a person chose is theirs.

// Tier is the fleet's own severity scale for a ticket.
type Tier int

const (
	TierNone Tier = iota // no priority is set
	TierLow
	TierMedium
	TierHigh
	TierCritical
)

func (t Tier) String() string {
	switch t {
	case TierLow:
		return "low"
	case TierMedium:
		return "medium"
	case TierHigh:
		return "high"
	case TierCritical:
		return "critical"
	}
	return "none"
}

// Lower is one tier down, never below low; none stays none.
func (t Tier) Lower() Tier {
	if t > TierLow {
		return t - 1
	}
	return t
}

// Tiers lists the four tiers, highest first.
var Tiers = []Tier{TierCritical, TierHigh, TierMedium, TierLow}

// Priorities maps tiers to a project's priority names (JIRA_PRIORITY_*), and
// says whether the fleet may raise an existing ticket (JIRA_PRIORITY_RAISE).
type Priorities struct {
	Critical, High, Medium, Low string
	Raise                       bool
}

// Name is the priority name for a tier; "" means file without one.
func (p Priorities) Name(t Tier) string {
	switch t {
	case TierCritical:
		return strings.TrimSpace(p.Critical)
	case TierHigh:
		return strings.TrimSpace(p.High)
	case TierMedium:
		return strings.TrimSpace(p.Medium)
	case TierLow:
		return strings.TrimSpace(p.Low)
	}
	return ""
}

// Any reports whether any tier has a name.
func (p Priorities) Any() bool {
	for _, t := range Tiers {
		if p.Name(t) != "" {
			return true
		}
	}
	return false
}

// TierOf is the highest tier whose name is this priority (case ignored), or
// TierNone when the name is none of the fleet's - a priority a person picked
// from outside the mapping ranks below every tier, so it can be raised from
// only if the fleet set it, which it cannot have.
func (p Priorities) TierOf(name string) Tier {
	name = strings.TrimSpace(name)
	if name == "" {
		return TierNone
	}
	for _, t := range Tiers {
		if n := p.Name(t); n != "" && strings.EqualFold(n, name) {
			return t
		}
	}
	return TierNone
}

// CVETier is a CVE ticket's tier and the reason, in words for a comment: the
// highest of its signals, each read on its own standard's scale.
//
//   - CISA KEV: critical, always - exploited in the wild.
//   - CVSS base score: 9.0 critical, 7.0 high, 4.0 medium (CVSS v3 bands).
//   - QDS: 90 critical, 70 high, 40 medium (Qualys's own bands).
//   - Qualys severity 5: high.
//
// Anything below all of those is low.
func CVETier(f Finding) (Tier, string) {
	best, why := TierLow, "below every priority threshold"
	consider := func(t Tier, reason string) {
		if t > best {
			best, why = t, reason
		}
	}
	if f.KEV {
		consider(TierCritical, "on CISA KEV, exploited in the wild")
	}
	if v, ok := CVSSScore(f); ok {
		s := "CVSS " + strconv.FormatFloat(v, 'f', -1, 64)
		switch {
		case v >= 9.0:
			consider(TierCritical, s)
		case v >= 7.0:
			consider(TierHigh, s)
		case v >= 4.0:
			consider(TierMedium, s)
		}
	}
	if f.QDS > 0 {
		s := "QDS " + strconv.Itoa(f.QDS)
		switch {
		case f.QDS >= 90:
			consider(TierCritical, s)
		case f.QDS >= 70:
			consider(TierHigh, s)
		case f.QDS >= 40:
			consider(TierMedium, s)
		}
	}
	if f.Severity >= 5 {
		consider(TierHigh, "Qualys severity 5")
	}
	return best, why
}

// DefenderTier is an attack path's tier: its Defender risk level, and
// critical whenever a CVE on the path is on CISA KEV (urgent).
func DefenderTier(risk string, urgent bool) (Tier, string) {
	if urgent {
		return TierCritical, "a CVE on this attack path is on CISA KEV"
	}
	r := strings.ToLower(strings.TrimSpace(risk))
	switch r {
	case "critical":
		return TierCritical, "Defender rates this attack path Critical"
	case "high":
		return TierHigh, "Defender rates this attack path High"
	case "medium":
		return TierMedium, "Defender rates this attack path Medium"
	case "low":
		return TierLow, "Defender rates this attack path Low"
	}
	return TierNone, "Defender gave no risk level"
}

// AssessTier is a compromise-assessment action's tier: the worst severity the
// assessor gave its findings. A possible sign of compromise is at least high,
// whatever its severity; the identity and endpoint findings, which the
// assessor does not rate, are medium.
func AssessTier(severity string, lead bool) (Tier, string) {
	t, why := TierMedium, "the assessor gave this finding no severity"
	switch s := strings.ToLower(strings.TrimSpace(severity)); s {
	case "critical":
		t, why = TierCritical, "the assessor rates a finding here Critical"
	case "high":
		t, why = TierHigh, "the assessor rates a finding here High"
	case "medium":
		why = "the assessor rates a finding here Medium"
	case "low", "info":
		t, why = TierLow, "the assessor rates this Low"
	}
	if lead && t != TierCritical && t != TierHigh {
		return TierHigh, "it is a possible sign of compromise"
	}
	return t, why
}

// WASTier is an application-security ticket's tier from the worst CONFIRMED
// and the worst POTENTIAL finding on it (Qualys WAS severity 1-5, 0 for
// none). Confirmed: 5 critical, 4 high, 3 medium, 2 and 1 low. A potential
// finding counts one tier lower: the scanner could not prove it.
func WASTier(worstConfirmed, worstPotential int) (Tier, string) {
	of := func(sev int) Tier {
		switch {
		case sev >= 5:
			return TierCritical
		case sev == 4:
			return TierHigh
		case sev == 3:
			return TierMedium
		case sev >= 1:
			return TierLow
		}
		return TierNone
	}
	c, p := of(worstConfirmed), of(worstPotential).Lower()
	if p > c {
		return p, fmt.Sprintf("worst finding is severity %d, potential only (one tier lower)", worstPotential)
	}
	if c == TierNone {
		return TierNone, "no findings"
	}
	return c, fmt.Sprintf("worst confirmed finding is severity %d", worstConfirmed)
}

// ─── what the fleet set, kept on the ticket ─────────────────────────────────

// PriorityPropKey is the issue property that records the priority the fleet
// set. Shared by every lane, and separate from each lane's own state, so the
// raise rule is the same everywhere.
const PriorityPropKey = "cti-priority"

// PriorityState is that property.
type PriorityState struct {
	// Set is the priority name the fleet last set. A ticket whose current
	// priority is not this one had it changed by a person.
	Set   string    `json:"set"`
	SetAt time.Time `json:"setAt"`
	// Noted is the name the fleet last said, in a comment, that it would now
	// choose, on a ticket whose priority a person set. Said once per name.
	Noted string `json:"noted,omitempty"`
}

// RaiseKind is what PlanRaise decided.
type RaiseKind string

const (
	RaiseNothing RaiseKind = "nothing"
	RaiseSet     RaiseKind = "raise"
	RaiseNote    RaiseKind = "note"
)

// RaisePlan is PlanRaise's answer: To is the name to raise to, or to name in
// the note; Why is for the log.
type RaisePlan struct {
	Kind RaiseKind
	To   string
	Why  string
}

// NeedsLook reports whether a ticket at current priority could be raised to
// want at all - the cheap test, from the search result alone, before the
// PriorityState is read.
func (p Priorities) NeedsLook(current string, want Tier) bool {
	return p.Raise && p.Name(want) != "" && p.TierOf(current) < want
}

// PlanRaise decides whether an open ticket's priority changes. Pure, so it is
// tested. current is the ticket's priority now, st and found what the fleet
// recorded on it, want the tier the finding earns today.
//
//   - Never lower: a want at or below the current tier changes nothing.
//   - Raise only a priority the fleet set: current equals st.Set.
//   - A priority a person set is left alone, and the fleet says so only for
//     a tier above any it has said before: the morning pass (which knows KEV)
//     and the follow-up (which does not) can rate one CVE differently, and
//     alternating notes would read as a downgrade.
//   - A ticket with no record (filed before priorities, or with the tier's
//     name unset) is left alone, silently: commenting on every older ticket
//     on the first run would be a storm.
//   - So is one whose recorded name is no longer in the mapping (an operator
//     renamed a tier): the fleet cannot tell where the old name ranks, and
//     "raising" to the new name could lower it.
//   - So is one a person set to a name outside the mapping ("Blocker"), or
//     whose priority the search cannot read: neither can be ranked.
func PlanRaise(p Priorities, current string, st PriorityState, found bool, want Tier) RaisePlan {
	to := p.Name(want)
	cur := p.TierOf(current)
	switch {
	case !p.Raise:
		return RaisePlan{Kind: RaiseNothing, Why: "JIRA_PRIORITY_RAISE is off"}
	case to == "":
		return RaisePlan{Kind: RaiseNothing, Why: "no priority name for tier " + want.String()}
	case cur >= want:
		return RaisePlan{Kind: RaiseNothing, Why: "already at " + current}
	case !found || strings.TrimSpace(st.Set) == "":
		return RaisePlan{Kind: RaiseNothing, Why: "the fleet has no record of setting its priority"}
	case p.TierOf(st.Set) == TierNone:
		return RaisePlan{Kind: RaiseNothing, Why: "the fleet set " + st.Set + ", which is no longer a JIRA_PRIORITY_* name"}
	case strings.EqualFold(strings.TrimSpace(current), strings.TrimSpace(st.Set)):
		return RaisePlan{Kind: RaiseSet, To: to, Why: "raise " + current + " to " + to}
	case cur == TierNone:
		return RaisePlan{Kind: RaiseNothing, Why: "set by hand to a priority outside the mapping (" + current + ")"}
	case strings.TrimSpace(st.Noted) != "" && p.TierOf(st.Noted) >= want:
		return RaisePlan{Kind: RaiseNothing, Why: "set by hand; already said the fleet would choose " + st.Noted}
	}
	return RaisePlan{Kind: RaiseNote, To: to, Why: "set by hand (" + current + "); say the fleet would choose " + to}
}

// RaisedComment is the comment that goes with a raise.
func RaisedComment(from, to, why string) string {
	if strings.TrimSpace(from) == "" {
		from = "none"
	}
	return fmt.Sprintf("The fleet raised this ticket's priority from %s to %s: %s.", from, to, why)
}

// NotedComment is the one comment on a ticket whose priority a person set.
func NotedComment(current, to, why string) string {
	return fmt.Sprintf("The fleet now rates this ticket %s (%s). Its priority, %s, was set by hand, "+
		"so the fleet has left it as it is.", to, why, current)
}

// SetPriority changes an issue's priority by name. Needs EDIT_ISSUES.
func (c *Client) SetPriority(ctx context.Context, key, name string) error {
	path := "/rest/api/2/issue/" + url.PathEscape(key)
	body := map[string]any{"fields": map[string]any{"priority": map[string]string{"name": name}}}
	err := c.do(ctx, http.MethodPut, path, body, nil)
	auditJira("jira.issue.priority", key, "priority="+name, err)
	return err
}

// RecordPriority writes the PriorityState after the fleet set a priority.
func (c *Client) RecordPriority(ctx context.Context, key string, st PriorityState) error {
	return c.SetProperty(ctx, key, PriorityPropKey, st)
}

// refusedPriority reports whether a create was refused because of the
// priority field: a 400 whose field errors name it.
func refusedPriority(err error) bool {
	var se *StatusError
	if !errors.As(err, &se) || se.Code != http.StatusBadRequest {
		return false
	}
	for _, f := range se.Fields {
		if f == "priority" {
			return true
		}
	}
	return false
}
