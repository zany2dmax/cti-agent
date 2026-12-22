package main

import (
	"context"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/jira"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

// PRIORITY: THE LANES' SIDE (internal/jira/priority.go has the rules)
//
// Each lane asks for a tier when it files, and asks again when it updates an
// open ticket; raiseIfDue is the one place an existing ticket's priority
// changes. The domains and VM scan tickets are not findings with a
// severity, so their tier is fixed.

const (
	domainsTier = jira.TierMedium // DNS lock-down of parked domains
	vmscanTier  = jira.TierLow    // the network team's spreadsheet fixes
)

// prio is the run's JIRA_PRIORITY_* settings, set once in run(). The zero
// value - every tier unset, raising off - is how the fleet behaved before
// priorities, and is what tests get.
var prio jira.Priorities

// prioritiesOf is the JIRA_PRIORITY_* settings as the jira package reads them.
func prioritiesOf(cfg config.Config) jira.Priorities {
	return jira.Priorities{
		Critical: cfg.JiraPriorityCritical,
		High:     cfg.JiraPriorityHigh,
		Medium:   cfg.JiraPriorityMedium,
		Low:      cfg.JiraPriorityLow,
		Raise:    cfg.JiraPriorityRaise,
	}
}

// priorityWords names the priority a tier is filed with, for a preview.
func priorityWords(t jira.Tier) string {
	if t == jira.TierNone {
		return "none"
	}
	if n := prio.Name(t); n != "" {
		return n
	}
	return "none (JIRA_PRIORITY_" + strings.ToUpper(t.String()) + " unset)"
}

// logPriority says when a ticket did not get, or the fleet did not record,
// the priority it asked for. The ticket exists either way.
func logPriority(res jira.IssueResult) {
	if res.PriorityNote != "" {
		logf("WARNING: %s: %s", safelog.Line(res.Key), safelog.Line(res.PriorityNote))
	}
}

// raiseIfDue raises an open ticket's priority when its finding now earns a
// higher tier and the fleet set the current one, or says once that it would
// when a person set it (jira.PlanRaise). The caller has checked the write
// gate for a real run. It returns a few words for the run's outcome, "" when
// nothing changed.
//
// Nothing here fails the caller: a priority is never worth a lane's run.
func raiseIfDue(ctx context.Context, c *jira.Client, p jira.Priorities, issue jira.Issue,
	want jira.Tier, why string, forReal bool) string {

	current := issue.PriorityName()
	if issue.IsDone() || !p.NeedsLook(current, want) {
		return ""
	}
	var st jira.PriorityState
	found, err := c.GetProperty(ctx, issue.Key, jira.PriorityPropKey, &st)
	if err != nil {
		logf("WARNING: could not read the priority record on %s - priority left as it is: %s",
			issue.Key, safelog.Line(err.Error()))
		return ""
	}
	plan := jira.PlanRaise(p, current, st, found, want)
	logf("priority of %s: %s", issue.Key, safelog.Line(plan.Why))
	switch plan.Kind {
	case jira.RaiseSet:
		if !forReal {
			logf("DRY RUN %s: would raise its priority from %s to %s (%s)",
				issue.Key, safelog.Line(current), safelog.Line(plan.To), safelog.Line(why))
			return "would raise priority to " + plan.To
		}
		if err := c.SetPriority(ctx, issue.Key, plan.To); err != nil {
			logf("WARNING: could not raise the priority of %s to %s: %s",
				issue.Key, safelog.Line(plan.To), safelog.Line(err.Error()))
			return ""
		}
		if err := c.AddComment(ctx, issue.Key, jira.RaisedComment(current, plan.To, why)); err != nil {
			logf("WARNING: raised %s to %s but the comment saying why was refused: %s",
				issue.Key, safelog.Line(plan.To), safelog.Line(err.Error()))
		}
		st.Set, st.SetAt, st.Noted = plan.To, time.Now().UTC(), ""
		if err := c.RecordPriority(ctx, issue.Key, st); err != nil {
			// Without the record the next run sees a priority it did not
			// set, and leaves it alone: the safe direction.
			logf("WARNING: raised %s but could not record it: %s", issue.Key, safelog.Line(err.Error()))
		}
		logf("raised the priority of %s from %s to %s", issue.Key, safelog.Line(current), safelog.Line(plan.To))
		return "priority raised to " + plan.To
	case jira.RaiseNote:
		if !forReal {
			logf("DRY RUN %s: would say the fleet now rates it %s (priority %s was set by hand)",
				issue.Key, safelog.Line(plan.To), safelog.Line(current))
			return ""
		}
		if err := c.AddComment(ctx, issue.Key, jira.NotedComment(current, plan.To, why)); err != nil {
			logf("WARNING: commenting on %s: %s", issue.Key, safelog.Line(err.Error()))
			return ""
		}
		st.Noted = plan.To
		if err := c.RecordPriority(ctx, issue.Key, st); err != nil {
			logf("WARNING: could not record the priority note on %s - the next run says it again: %s",
				issue.Key, safelog.Line(err.Error()))
		}
		return "noted the fleet would choose priority " + plan.To
	}
	return ""
}

// priorityTarget is one (project, issue type) the fleet files into.
type priorityTarget struct{ project, issueType, lanes string }

// priorityTargets lists them, each once. Supplier items get no priority.
func priorityTargets(cfg config.Config) []priorityTarget {
	var out []priorityTarget
	add := func(project, issueType, lane string) {
		project, issueType = strings.TrimSpace(project), strings.TrimSpace(issueType)
		if project == "" || issueType == "" {
			return
		}
		for i := range out {
			if strings.EqualFold(out[i].project, project) && strings.EqualFold(out[i].issueType, issueType) {
				out[i].lanes += ", " + lane
				return
			}
		}
		out = append(out, priorityTarget{project, issueType, lane})
	}
	add(cfg.JiraProjectKey, cfg.JiraIssueType, "CVE and AppSec")
	add(cfg.DefenderProject(), cfg.DefenderIssueType(), "Defender")
	add(cfg.DomainsProject(), cfg.DomainsIssueType(), "domains")
	add(cfg.VMScanProject(), cfg.VMScanIssueType(), "VM scan")
	return out
}

// checkPriorities is --check's priority report: read-only, and never a
// failure - a missing priority only means tickets are filed without one.
func checkPriorities(ctx context.Context, c *jira.Client, cfg config.Config) {
	p := prioritiesOf(cfg)
	if !p.Any() {
		logf("  priority: no JIRA_PRIORITY_* is set - tickets are filed with the project's default priority")
	} else {
		raise := "on"
		if !p.Raise {
			raise = "off (JIRA_PRIORITY_RAISE=0)"
		}
		logf("  priority: raising open tickets is %s", raise)
	}
	for _, t := range priorityTargets(cfg) {
		where := safelog.Line(t.project + " / " + t.issueType)
		types, err := c.IssueTypes(ctx, t.project)
		if err != nil {
			logf("  priority (%s): could not list issue types: %s", where, safelog.Line(err.Error()))
			continue
		}
		it, err := jira.ResolveIssueType(types, t.issueType)
		if err != nil {
			logf("  priority (%s): %s", where, safelog.Line(err.Error()))
			continue
		}
		fields, err := c.CreateFields(ctx, t.project, it.ID)
		if err != nil {
			logf("  priority (%s): could not read the create screen: %s", where, safelog.Line(err.Error()))
			continue
		}
		var offered []string
		onScreen := false
		for _, f := range fields {
			if f.FieldID != "priority" {
				continue
			}
			onScreen = true
			for _, v := range f.AllowedValues {
				if v.Name != "" {
					offered = append(offered, v.Name)
				}
			}
		}
		if !onScreen {
			mark := ""
			if p.Any() {
				mark = "  <- tickets here are filed without a priority"
			}
			logf("  priority (%s, %s): NOT on the create screen%s", where, safelog.Line(t.lanes), mark)
			continue
		}
		logf("  priority (%s, %s): on the create screen; offers %s",
			where, safelog.Line(t.lanes), safelog.Line(strings.Join(offered, ", ")))
		for _, tier := range jira.Tiers {
			name := p.Name(tier)
			switch {
			case name == "":
				logf("    %-8s -> (unset)  filed without a priority", tier)
			case containsFold(offered, name):
				logf("    %-8s -> %q  ok", tier, safelog.Line(name))
			default:
				logf("    %-8s -> %q  <- not offered here: filed without a priority", tier, safelog.Line(name))
			}
		}
	}
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(strings.TrimSpace(v), strings.TrimSpace(s)) {
			return true
		}
	}
	return false
}
