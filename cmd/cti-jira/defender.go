package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/defender"
	"github.com/zany2dmax/cti-agent/internal/jira"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

// ONE TICKET PER DEFENDER ATTACK PATH (design D3, D5, D8)
//
// The Defender lane's tickets file lists every open attack path at or above
// its minimum risk, and the paths that closed this run. Each path has ONE
// ticket, found by its own label (cti-defender-<path id>; Defender's path IDs
// are deterministic, so a path that comes back keeps its label), unassigned,
// in the project JIRA_DEFENDER_PROJECT_KEY names (else JIRA_PROJECT_KEY):
//
//   - no open ticket for an open path: file one. A path with a CVE on CISA
//     KEV is filed URGENT (summary and label), the same day (D3).
//   - an open ticket whose path changed (risk, KEV CVEs, vulnerable
//     software; the hash on the ticket): one comment with the new facts.
//   - a path that closed: one comment saying Defender no longer returns it,
//     as evidence for whoever closes the ticket (D8). The fleet never
//     closes it: a deallocated VM drops its path and reopens it on start.
//
// Every path is decided on its own, and one Jira failure does not stop the
// others. At most defenderMaxCreates tickets are filed in one run.

const (
	defenderLabel       = "cti-defender"
	defenderUrgentLabel = "cti-defender-urgent"
	defenderPropKey     = "cti-defender"
	defenderMaxCreates  = 20
	defenderRefKind     = "defender-path"
)

type defenderTicketState struct {
	Hash     string    `json:"hash"`
	PostedAt time.Time `json:"postedAt"`
	Closed   bool      `json:"closed,omitempty"`
}

func defenderPathLabel(id string) string { return defenderLabel + "-" + strings.ToLower(id) }

func defenderJQL(projectKey, label string) string {
	return fmt.Sprintf(`project = %q AND labels = "cti-agent" AND labels = %q AND %s AND statusCategory != Done ORDER BY created DESC`,
		projectKey, label, jira.ReporterClause())
}

type defenderPlan string

const (
	defNothing defenderPlan = "nothing"
	defCreate  defenderPlan = "create"
	defUpdate  defenderPlan = "update"
	defClosed  defenderPlan = "closed"
)

// planDefender decides one path, without touching Jira. Pure, so it is
// tested. hash is "" for a path that closed.
func planDefender(open *jira.Issue, prev defenderTicketState, closed bool, hash string) (defenderPlan, string) {
	switch {
	case closed && open == nil:
		return defNothing, "closed, and no open ticket"
	case closed && prev.Closed:
		return defNothing, open.Key + " already told the path closed"
	case closed:
		return defClosed, open.Key + " is open and its path closed"
	case open == nil:
		return defCreate, "no open ticket"
	case prev.Closed:
		return defUpdate, open.Key + " was told the path closed, and it is back"
	case prev.Hash == hash:
		return defNothing, open.Key + " already has these facts"
	}
	return defUpdate, open.Key + " is open and the path changed"
}

func doDefenderPaths(ctx context.Context, c *jira.Client, cfg config.Config,
	path string, forReal bool, now time.Time, refOut string) int {

	refs := defender.TicketRefs{Paths: map[string]ticketref.Ref{}}
	writeRefs := func() {
		if refOut == "" {
			return
		}
		b, _ := json.MarshalIndent(refs, "", "  ")
		if err := os.WriteFile(refOut, b, 0o600); err != nil {
			logf("WARNING: could not write %s: %s", safelog.Line(refOut), safelog.Line(err.Error()))
		}
	}
	defer writeRefs()

	tf, err := defender.ReadTickets(path)
	if err != nil {
		return die("%s is not a cti-defender tickets file: %s", safelog.Line(path), safelog.Line(err.Error()))
	}
	project := cfg.DefenderProject()
	if strings.TrimSpace(project) == "" {
		for _, p := range tf.Open {
			refs.Paths[p.ID] = ticketref.Ref{Action: "error", Note: "no Jira project is configured"}
		}
		return die("no Jira project: set JIRA_PROJECT_KEY (or JIRA_DEFENDER_PROJECT_KEY)")
	}
	gateErr := jira.CheckAllowed(project, cfg.JiraAllowCreate)
	if forReal && gateErr != nil {
		logf("WRITE GATE CLOSED - no Defender ticket will be filed or updated: %s", safelog.Line(gateErr.Error()))
	}
	logf("defender: %d open path(s), %d closed this run, project %s", len(tf.Open), len(tf.Closed), project)

	created := 0
	one := func(id string, closed bool, tp *defender.TicketPath, tc *defender.TicketClosed) {
		label := defenderPathLabel(id)
		issues, err := c.Search(ctx, defenderJQL(project, label), 5)
		if err != nil {
			logf("WARNING: %s: Jira could not be searched: %s", id, safelog.Line(err.Error()))
			refs.Paths[id] = ticketref.Ref{Action: "error", Note: "Jira could not be searched for its ticket"}
			return
		}
		var open *jira.Issue
		if len(issues) > 0 {
			open = &issues[0]
		}
		ref := func(action, note string) ticketref.Ref {
			r := ticketref.Ref{Action: action, Note: note}
			if open != nil {
				r.Key, r.URL, r.Status = open.Key, c.BrowseURL(open.Key), open.Fields.Status.Name
			}
			return r
		}
		var prev defenderTicketState
		if open != nil {
			if _, err := c.GetProperty(ctx, open.Key, defenderPropKey, &prev); err != nil {
				logf("WARNING: could not read what %s was last told - leaving it alone this run: %s",
					open.Key, safelog.Line(err.Error()))
				refs.Paths[id] = ref("error", "could not read what it was last told, so it was left alone")
				return
			}
		}
		hash := ""
		if tp != nil {
			hash = tp.Hash
		}
		plan, why := planDefender(open, prev, closed, hash)
		logf("defender: %s: %s", id, why)
		// Priority apart from the comment plan; a closed path is never raised.
		if open != nil && tp != nil && (!forReal || gateErr == nil) {
			tier, twhy := jira.DefenderTier(tp.Risk, tp.Urgent)
			raiseIfDue(ctx, c, prio, *open, tier, twhy, forReal)
		}
		if plan == defNothing {
			if open == nil {
				refs.Paths[id] = ref("none", "")
			} else {
				refs.Paths[id] = ref("unchanged", "")
			}
			return
		}
		if plan == defCreate && created >= defenderMaxCreates {
			refs.Paths[id] = ref("skipped", fmt.Sprintf("more than %d new tickets in one run; the next run files it", defenderMaxCreates))
			return
		}
		if !forReal {
			if plan == defCreate {
				created++
				refs.Paths[id] = ref("would-create", "")
				tier, _ := jira.DefenderTier(tp.Risk, tp.Urgent)
				fmt.Println(defenderSummary(*tp) + " (priority " + priorityWords(tier) + ")")
				fmt.Println(defenderBody(*tp, tf.KEVUnavailable, now))
			} else {
				refs.Paths[id] = ref("would-comment", "")
			}
			return
		}
		if gateErr != nil {
			refs.Paths[id] = ref("gate-closed", "the Jira write gate is closed (JIRA_ALLOW_CREATE)")
			return
		}
		st := defenderTicketState{Hash: hash, PostedAt: now.UTC()}
		switch plan {
		case defCreate:
			labels := []string{"cti-agent", defenderLabel, label, jira.RemediationLabel}
			if tp.Urgent {
				labels = append(labels, defenderUrgentLabel)
			}
			tier, _ := jira.DefenderTier(tp.Risk, tp.Urgent)
			res, err := c.CreateIssue(ctx, jira.IssueRequest{
				ProjectKey: project, IssueType: cfg.DefenderIssueType(),
				Summary: defenderSummary(*tp), Description: defenderBody(*tp, tf.KEVUnavailable, now),
				Labels: labels, Priority: prio.Name(tier),
			})
			var cont *jira.ContinuationError
			if errors.As(err, &cont) {
				logf("WARNING: %s", safelog.Line(err.Error()))
				err = nil
			}
			if err != nil {
				logf("WARNING: %s: Jira refused the ticket: %s", id, safelog.Line(err.Error()))
				refs.Paths[id] = ref("error", "Jira refused to create it")
				return
			}
			created++
			logPriority(res)
			if err := c.SetProperty(ctx, res.Key, defenderPropKey, st); err != nil {
				logf("WARNING: could not record the facts on %s - the next run will comment: %s", res.Key, safelog.Line(err.Error()))
			}
			logf("filed %s", res.Key)
			refs.Paths[id] = ticketref.Ref{Action: "created", Key: res.Key, URL: c.BrowseURL(res.Key)}
		case defUpdate, defClosed:
			text := ""
			if plan == defClosed {
				st.Closed, st.Hash = true, prev.Hash
				text = fmt.Sprintf("%s\n\nThe fleet's Defender lane checks every 4 hours (%s). It does not close this "+
					"ticket: a path also drops when its VM is deallocated, and comes back when the VM starts.",
					wikiEscape(tc.Line), now.UTC().Format("2006-01-02 15:04 UTC"))
			} else {
				text = "Defender for Cloud's view of this path changed. The facts as of " +
					now.UTC().Format("2006-01-02 15:04 UTC") + ":\n\n" + defenderBody(*tp, tf.KEVUnavailable, now)
			}
			if err := c.AddComment(ctx, open.Key, text); err != nil {
				logf("WARNING: commenting on %s: %s", open.Key, safelog.Line(err.Error()))
				refs.Paths[id] = ref("error", "the comment was refused")
				return
			}
			if err := c.SetProperty(ctx, open.Key, defenderPropKey, st); err != nil {
				logf("WARNING: could not record the facts on %s: %s", open.Key, safelog.Line(err.Error()))
			}
			logf("commented on %s", open.Key)
			refs.Paths[id] = ref("commented", "")
		}
	}
	for i := range tf.Open {
		one(tf.Open[i].ID, false, &tf.Open[i], nil)
	}
	for i := range tf.Closed {
		one(tf.Closed[i].ID, true, nil, &tf.Closed[i])
	}
	emit(map[string]any{"mode": modeName(forReal), "action": "defender-paths", "created": created, "paths": len(refs.Paths)})
	return exitOK
}

func defenderSummary(p defender.TicketPath) string {
	s := "Defender: " + p.Headline
	if p.Urgent {
		s = "URGENT " + s
	}
	return oneLine(s, 240)
}

func defenderBody(p defender.TicketPath, kevUnavailable bool, now time.Time) string {
	var b strings.Builder
	if p.Urgent {
		fmt.Fprintf(&b, "*URGENT:* %d CVE(s) on this path are on CISA KEV, exploited in the wild: %s\n\n",
			len(p.KEV), wikiEscape(strings.Join(capList(p.KEV, 10), ", ")))
	}
	for _, kv := range p.Facts {
		fmt.Fprintf(&b, "*%s:* %s\n", wikiEscape(kv[0]), wikiEscape(kv[1]))
	}
	if len(p.Software) > 0 {
		b.WriteString("\nh3. Vulnerable software\n")
		for _, s := range p.Software {
			fmt.Fprintf(&b, "* %s\n", wikiEscape(s))
		}
		if p.More > 0 {
			fmt.Fprintf(&b, "* and %d more packages (see the portal)\n", p.More)
		}
	}
	if p.Portal != "" {
		fmt.Fprintf(&b, "\n[Open the attack path in the Azure portal|%s]\n", p.Portal)
	}
	fmt.Fprintf(&b, "\nFiled by the fleet's Defender lane, which reads Defender for Cloud through Azure Resource Graph "+
		"(read-only), on %s. Attack path ID %s.", now.UTC().Format("2006-01-02"), p.ID)
	if kevUnavailable {
		b.WriteString(" The KEV catalog could not be read this run, so no CVE was checked against it.")
	}
	return b.String()
}

func capList(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return append(append([]string{}, list[:n]...), fmt.Sprintf("and %d more", len(list)-n))
}
