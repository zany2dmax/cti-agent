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

// ONE TICKET PER RESOURCE PER DAY FOR DEFENDER ALERTS (alerts design D21, D22, D24, D27, D28)
//
// cti-defender --alerts lists every ticket group (the High alerts on one
// resource first reported on one UTC day) with an alert seen in its lookback.
// Each group has ONE ticket, found by its label (cti-defender-alert-<group>),
// in the Defender project (JIRA_DEFENDER_PROJECT_KEY, else JIRA_PROJECT_KEY),
// always URGENT: a High Defender alert may be a live compromise.
//
//   - an open group with no open ticket: file one;
//   - an open group whose alerts changed (a new alert on the resource, or
//     one closed while others stay open; the hash on the ticket): comment;
//   - a group whose alerts are ALL closed in Defender: close the ticket, if
//     the project is in JIRA_ALLOW_CLOSE. Resolved closes with
//     JIRA_CLOSE_TRANSITION / JIRA_CLOSE_RESOLUTION; all Dismissed closes
//     with JIRA_DEFENDER_DISMISS_TRANSITION / _RESOLUTION when set (D28).
//     With the close gate shut, the ticket gets one comment saying Defender
//     closed every alert, and is left for a person to close.
//
// Unlike attack paths (which drop when a VM is deallocated), an alert's
// status is a person's decision in Defender, so closing the ticket on it is
// safe. One Jira failure does not stop the others; at most
// defenderMaxCreates tickets are filed in one run.

const (
	defenderAlertLabel   = "cti-defender-alert"
	defenderAlertPropKey = "cti-defender-alert"
)

type defenderAlertState struct {
	Hash     string    `json:"hash"`
	PostedAt time.Time `json:"postedAt"`
	// Closed: the ticket was told every alert closed (the close gate was shut).
	Closed bool `json:"closed,omitempty"`
}

func defenderAlertGroupLabel(k string) string { return defenderAlertLabel + "-" + k }

type alertPlan string

const (
	alNothing alertPlan = "nothing"
	alCreate  alertPlan = "create"
	alComment alertPlan = "comment"
	alClose   alertPlan = "close"
)

// planDefenderAlert decides one group, without touching Jira. Pure, so it is tested.
func planDefenderAlert(open *jira.Issue, prev defenderAlertState, g defender.AlertGroup) (alertPlan, string) {
	switch {
	case !g.Open && open == nil:
		return alNothing, "every alert closed, and no open ticket"
	case !g.Open && prev.Closed:
		return alNothing, open.Key + " was already told every alert closed"
	case !g.Open:
		return alClose, open.Key + " is open and every alert on it closed in Defender"
	case open == nil:
		return alCreate, "no open ticket"
	case prev.Hash == g.Hash:
		return alNothing, open.Key + " already has these alerts"
	}
	return alComment, open.Key + " is open and its alerts changed"
}

func doDefenderAlerts(ctx context.Context, c *jira.Client, cfg config.Config,
	path string, forReal bool, now time.Time, refOut string) int {

	refs := defender.AlertTicketRefs{Groups: map[string]ticketref.Ref{}}
	defer func() {
		if refOut == "" {
			return
		}
		b, _ := json.MarshalIndent(refs, "", "  ")
		if err := os.WriteFile(refOut, b, 0o600); err != nil {
			logf("WARNING: could not write %s: %s", safelog.Line(refOut), safelog.Line(err.Error()))
		}
	}()

	tf, err := defender.ReadAlertTickets(path)
	if err != nil {
		return die("%s is not a cti-defender alert tickets file: %s", safelog.Line(path), safelog.Line(err.Error()))
	}
	project := cfg.DefenderProject()
	if strings.TrimSpace(project) == "" {
		for _, g := range tf.Groups {
			refs.Groups[g.Key] = ticketref.Ref{Action: "error", Note: "no Jira project is configured"}
		}
		return die("no Jira project: set JIRA_PROJECT_KEY (or JIRA_DEFENDER_PROJECT_KEY)")
	}
	gateErr := jira.CheckAllowed(project, cfg.JiraAllowCreate)
	if forReal && gateErr != nil {
		logf("WRITE GATE CLOSED - no Defender alert ticket will be filed, updated or closed: %s", safelog.Line(gateErr.Error()))
	}
	closeErr := jira.CheckCloseAllowed(project, cfg.JiraAllowClose)
	open := 0
	for _, g := range tf.Groups {
		if g.Open {
			open++
		}
	}
	logf("defender alerts: %d group(s), %d with open alerts, project %s", len(tf.Groups), open, project)

	created := 0
	for i := range tf.Groups {
		g := &tf.Groups[i]
		label := defenderAlertGroupLabel(g.Key)
		issues, err := c.Search(ctx, defenderJQL(project, label), 5)
		if err != nil {
			logf("WARNING: %s: Jira could not be searched: %s", g.Key, safelog.Line(err.Error()))
			refs.Groups[g.Key] = ticketref.Ref{Action: "error", Note: "Jira could not be searched for its ticket"}
			continue
		}
		var is *jira.Issue
		if len(issues) > 0 {
			is = &issues[0]
		}
		ref := func(action, note string) ticketref.Ref {
			r := ticketref.Ref{Action: action, Note: note}
			if is != nil {
				r.Key, r.URL, r.Status = is.Key, c.BrowseURL(is.Key), is.Fields.Status.Name
			}
			return r
		}
		var prev defenderAlertState
		if is != nil {
			if _, err := c.GetProperty(ctx, is.Key, defenderAlertPropKey, &prev); err != nil {
				logf("WARNING: could not read what %s was last told - leaving it alone this run: %s",
					is.Key, safelog.Line(err.Error()))
				refs.Groups[g.Key] = ref("error", "could not read what it was last told, so it was left alone")
				continue
			}
		}
		plan, why := planDefenderAlert(is, prev, *g)
		logf("defender alerts: %s: %s", g.Key, why)
		switch {
		case plan == alNothing && is == nil:
			refs.Groups[g.Key] = ref("none", "")
			continue
		case plan == alNothing:
			refs.Groups[g.Key] = ref("unchanged", "")
			continue
		case plan == alCreate && created >= defenderMaxCreates:
			refs.Groups[g.Key] = ref("skipped", fmt.Sprintf("more than %d new tickets in one run; the next run files it", defenderMaxCreates))
			continue
		}
		closeComment := ""
		var choice jira.CloseChoice
		if plan == alClose {
			closeComment = alertCloseComment(*g, now)
			tr, res := cfg.JiraCloseTransition, cfg.JiraCloseResolution
			if g.Dismissed && (cfg.JiraDefenderDismissTransition != "" || cfg.JiraDefenderDismissResolution != "") {
				tr, res = cfg.JiraDefenderDismissTransition, cfg.JiraDefenderDismissResolution
			}
			ts, err := c.Transitions(ctx, is.Key)
			if err == nil {
				choice, err = jira.ChooseClose(ts, tr, res)
			}
			if err != nil {
				logf("WARNING: %s: cannot close it: %s", is.Key, safelog.Line(err.Error()))
				refs.Groups[g.Key] = ref("error", "every alert closed, but the ticket could not be closed: "+err.Error())
				continue
			}
		}
		if !forReal {
			switch plan {
			case alCreate:
				created++
				refs.Groups[g.Key] = ref("would-create", "")
				fmt.Println(defenderAlertSummary(*g) + " (priority " + priorityWords(jira.TierCritical) + ")")
				fmt.Println(defenderAlertBody(*g, now))
			case alComment:
				refs.Groups[g.Key] = ref("would-comment", "")
			case alClose:
				gate := ""
				if closeErr != nil {
					gate = " (the close gate is shut: JIRA_ALLOW_CLOSE; it would be commented on instead)"
				}
				fmt.Printf("===== would close %s via transition %q%s\n%s\n", safelog.Line(is.Key),
					safelog.Line(oneLine(choice.Transition.Name, 60)), gate, safelog.Line(closeComment))
				refs.Groups[g.Key] = ref("would-close", "")
			}
			continue
		}
		if gateErr != nil {
			refs.Groups[g.Key] = ref("gate-closed", "the Jira write gate is closed (JIRA_ALLOW_CREATE)")
			continue
		}
		st := defenderAlertState{Hash: g.Hash, PostedAt: now.UTC()}
		switch plan {
		case alCreate:
			res, err := c.CreateIssue(ctx, jira.IssueRequest{
				ProjectKey: project, IssueType: cfg.DefenderIssueType(),
				Summary: defenderAlertSummary(*g), Description: defenderAlertBody(*g, now),
				Labels: []string{"cti-agent", defenderLabel, defenderUrgentLabel, defenderAlertLabel, label,
					jira.RemediationLabel},
				Priority: prio.Name(jira.TierCritical),
			})
			var cont *jira.ContinuationError
			if errors.As(err, &cont) {
				logf("WARNING: %s", safelog.Line(err.Error()))
				err = nil
			}
			if err != nil {
				logf("WARNING: %s: Jira refused the ticket: %s", g.Key, safelog.Line(err.Error()))
				refs.Groups[g.Key] = ref("error", "Jira refused to create it")
				continue
			}
			created++
			logPriority(res)
			if err := c.SetProperty(ctx, res.Key, defenderAlertPropKey, st); err != nil {
				logf("WARNING: could not record the alerts on %s - the next run will comment: %s", res.Key, safelog.Line(err.Error()))
			}
			logf("filed %s", res.Key)
			refs.Groups[g.Key] = ticketref.Ref{Action: "created", Key: res.Key, URL: c.BrowseURL(res.Key)}
		case alComment:
			text := "Defender for Cloud's alerts on this resource changed. As of " +
				now.UTC().Format("2006-01-02 15:04 UTC") + ":\n\n" + defenderAlertBody(*g, now)
			if err := c.AddComment(ctx, is.Key, text); err != nil {
				logf("WARNING: commenting on %s: %s", is.Key, safelog.Line(err.Error()))
				refs.Groups[g.Key] = ref("error", "the comment was refused")
				continue
			}
			if err := c.SetProperty(ctx, is.Key, defenderAlertPropKey, st); err != nil {
				logf("WARNING: could not record the alerts on %s: %s", is.Key, safelog.Line(err.Error()))
			}
			logf("commented on %s", is.Key)
			refs.Groups[g.Key] = ref("commented", "")
		case alClose:
			if closeErr != nil {
				// Told once; a person closes it.
				st.Closed = true
				text := closeComment + "\n\nThe fleet did not close this ticket: the project is not in JIRA_ALLOW_CLOSE."
				if err := c.AddComment(ctx, is.Key, text); err != nil {
					logf("WARNING: commenting on %s: %s", is.Key, safelog.Line(err.Error()))
					refs.Groups[g.Key] = ref("error", "the comment was refused")
					continue
				}
				if err := c.SetProperty(ctx, is.Key, defenderAlertPropKey, st); err != nil {
					logf("WARNING: could not record the alerts on %s: %s", is.Key, safelog.Line(err.Error()))
				}
				logf("commented on %s (close gate shut)", is.Key)
				refs.Groups[g.Key] = ref("commented", "")
				continue
			}
			if err := c.Close(ctx, is.Key, choice, closeComment); err != nil {
				logf("WARNING: %s: the close was refused: %s", is.Key, safelog.Line(err.Error()))
				refs.Groups[g.Key] = ref("error", "every alert closed, but Jira refused the close")
				continue
			}
			logf("closed %s (%s)", is.Key, safelog.Line(choice.Transition.To.Name))
			r := ref("closed", "")
			r.Status = choice.Transition.To.Name
			refs.Groups[g.Key] = r
		}
	}
	emit(map[string]any{"mode": modeName(forReal), "action": "defender-alerts", "created": created, "groups": len(refs.Groups)})
	return exitOK
}

func defenderAlertSummary(g defender.AlertGroup) string {
	title := g.Alerts[0].Title
	if n := len(g.Alerts) + g.More; n > 1 {
		title = fmt.Sprintf("%d alerts", n)
	}
	return oneLine("URGENT Defender alert: "+title+" on "+g.Host, 240)
}

func defenderAlertBody(g defender.AlertGroup, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*URGENT:* Microsoft Defender for Cloud raised a High security alert on *%s*. "+
		"It may be a live compromise: look at it today.\n\n", wikiEscape(g.Host))
	for _, kv := range g.Facts {
		fmt.Fprintf(&b, "*%s:* %s\n", wikiEscape(kv[0]), wikiEscape(kv[1]))
	}
	for _, a := range g.Alerts {
		fmt.Fprintf(&b, "\nh3. %s (%s, %s)\n", wikiEscape(a.Title), wikiEscape(a.Severity), wikiEscape(a.Status))
		if a.Start != "" {
			fmt.Fprintf(&b, "*Started:* %s\n", wikiEscape(a.Start))
		}
		if a.Intent != "" {
			fmt.Fprintf(&b, "*Intent:* %s\n", wikiEscape(a.Intent))
		}
		if a.Description != "" {
			fmt.Fprintf(&b, "*What happened:* %s\n", wikiEscape(a.Description))
		}
		if len(a.Entities) > 0 {
			b.WriteString("*Entities* (addresses defanged):\n")
			for _, e := range a.Entities {
				fmt.Fprintf(&b, "* %s\n", wikiEscape(e))
			}
		}
		if len(a.Remediation) > 0 {
			b.WriteString("*Microsoft's remediation steps:*\n")
			for _, s := range a.Remediation {
				fmt.Fprintf(&b, "# %s\n", wikiEscape(s))
			}
		}
		if a.Portal != "" {
			fmt.Fprintf(&b, "[Open the alert in the Azure portal|%s]\n", a.Portal)
		}
	}
	if g.More > 0 {
		fmt.Fprintf(&b, "\n*%d more alerts on this resource are not listed here.* See them in Defender; "+
			"this ticket stays open until they are closed too.\n", g.More)
	}
	b.WriteString("\nh3. What to do\n" +
		"# Read the alert in Defender and decide: real, or a false positive?\n" +
		"# If real: isolate the machine, check the entities above, and follow Microsoft's steps.\n" +
		"# When done, set the alert to *Resolved* in Defender (or *Dismissed* if it was a false positive). " +
		"The fleet closes this ticket once every alert on it is closed in Defender.\n")
	fmt.Fprintf(&b, "\nFiled by the fleet's Defender lane, which reads Defender for Cloud alerts through Azure Resource Graph "+
		"(read-only), on %s. One ticket per resource per day: later High alerts on this resource today are added as comments.",
		now.UTC().Format("2006-01-02"))
	return b.String()
}

func alertCloseComment(g defender.AlertGroup, now time.Time) string {
	how := "Resolved"
	if g.Dismissed {
		how = "Dismissed (false positive or accepted risk)"
	}
	var titles []string
	for _, a := range g.Alerts {
		titles = append(titles, a.Title+" ("+a.Status+")")
	}
	return fmt.Sprintf("Every Defender alert on this ticket is closed in Defender for Cloud: %s. %s. "+
		"Checked by the fleet's Defender lane at %s.", how, wikiEscape(strings.Join(capList(titles, 10), "; ")),
		now.UTC().Format("2006-01-02 15:04 UTC"))
}
