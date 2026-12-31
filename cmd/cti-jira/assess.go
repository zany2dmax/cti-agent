package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	asticket "github.com/zany2dmax/cti-agent/internal/assess/ticket"
	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/jira"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

// ONE TICKET PER ACTION ON THE COMPROMISE ASSESSMENT'S TOP LIST
//
// The assess lane's tickets file is the month's top list: each action is one
// piece of work that fixes one or more of the assessor's findings. Each has ONE
// open ticket in JIRA_PROJECT_KEY, unassigned, found by its own label:
//
//   - no open ticket: file one, and link it to the closed one before it;
//   - an open ticket last told about another deck: one comment with this
//     month's counts;
//   - told about this deck already: nothing. A run that is repeated because the
//     email failed files and says nothing twice;
//   - closed since this deck came out: nothing. The next deck decides whether
//     the work held.
//
// The fleet never closes one: the deck is a month old when it is read, and an
// action that left the list was outranked, not fixed.

const (
	assessLabel   = "cti-assess"
	assessPropKey = "cti-assess"
	assessRefKind = "assess-action"
)

type assessTicketState struct {
	Hash     string    `json:"hash"`
	Deck     string    `json:"deck"`
	PostedAt time.Time `json:"postedAt"`
}

func assessActionLabel(slug string) string { return assessLabel + "-" + slug }

// assessJQL finds an action's tickets, open and closed, newest first.
func assessJQL(projectKey, label string) string {
	return fmt.Sprintf(`project = %q AND labels = "cti-agent" AND labels = %q AND %s ORDER BY created DESC`,
		projectKey, label, jira.ReporterClause())
}

type assessPlan string

const (
	asNothing assessPlan = "nothing"
	asClosed  assessPlan = "closed since this deck"
	asCreate  assessPlan = "create"
	asComment assessPlan = "comment"
)

// planAssess decides one action, without touching Jira. is is the open ticket,
// or the newest closed one when none is open.
func planAssess(is *jira.Issue, prev assessTicketState, deck, hash string) (assessPlan, string) {
	switch {
	case is == nil:
		return asCreate, "no ticket yet"
	case is.IsDone() && prev.Deck == deck:
		return asClosed, is.Key + " was closed after this deck came out"
	case is.IsDone():
		return asCreate, is.Key + " is closed and a later deck has it again"
	case prev.Hash == hash:
		return asNothing, is.Key + " already has this deck's facts"
	}
	return asComment, is.Key + " is open and this deck is new to it"
}

func doAssessTickets(ctx context.Context, c *jira.Client, cfg config.Config,
	path string, forReal bool, now time.Time, refOut string) int {

	refs := asticket.Refs{Actions: map[string]ticketref.Ref{}}
	defer func() {
		if refOut == "" {
			return
		}
		b, _ := json.MarshalIndent(refs, "", "  ")
		if err := os.WriteFile(refOut, b, 0o600); err != nil {
			logf("WARNING: could not write %s: %s", safelog.Line(refOut), safelog.Line(err.Error()))
		}
	}()

	tf, err := asticket.Read(path)
	if err != nil {
		return die("%s is not a cti-assess tickets file: %s", safelog.Line(path), safelog.Line(err.Error()))
	}
	project := cfg.JiraProjectKey
	if strings.TrimSpace(project) == "" {
		return die("no Jira project: set JIRA_PROJECT_KEY")
	}
	gateErr := jira.CheckAllowed(project, cfg.JiraAllowCreate)
	if forReal && gateErr != nil {
		logf("WRITE GATE CLOSED - no assessment ticket will be filed or updated: %s", safelog.Line(gateErr.Error()))
	}
	logf("assess: %d action(s) from the %s deck, project %s", len(tf.Actions), safelog.LineMax(tf.Month, 40), project)
	created, failed := 0, 0
	for i := range tf.Actions {
		r := oneAssess(ctx, c, cfg, tf, tf.Actions[i], forReal, gateErr != nil, now)
		refs.Actions[tf.Actions[i].Slug] = r
		switch r.Action {
		case "created", "would-create":
			created++
		case "error":
			failed++
		}
	}
	emit(map[string]any{"mode": modeName(forReal), "action": "assess-tickets", "created": created, "failed": failed, "actions": len(tf.Actions)})
	return exitOK
}

// oneAssess files or updates one action's ticket. A failure is this action's
// alone: the others still go.
func oneAssess(ctx context.Context, c *jira.Client, cfg config.Config, tf asticket.File, a asticket.Action,
	forReal, gateClosed bool, now time.Time) ticketref.Ref {

	label := assessActionLabel(a.Slug)
	issues, err := c.Search(ctx, assessJQL(cfg.JiraProjectKey, label), 20)
	if err != nil {
		logf("WARNING: %s: Jira could not be searched: %s", a.Slug, safelog.Line(err.Error()))
		return ticketref.Ref{Action: "error", Note: "Jira could not be searched for its ticket"}
	}
	var is *jira.Issue
	for i := range issues {
		if !issues[i].IsDone() {
			is = &issues[i]
			break
		}
	}
	if is == nil && len(issues) > 0 {
		is = &issues[0]
	}
	ref := func(action, note string) ticketref.Ref {
		r := ticketref.Ref{Action: action, Note: note}
		if is != nil {
			r.Key, r.URL, r.Status = is.Key, c.BrowseURL(is.Key), is.Fields.Status.Name
		}
		return r
	}
	var prev assessTicketState
	if is != nil {
		if _, err := c.GetProperty(ctx, is.Key, assessPropKey, &prev); err != nil {
			logf("WARNING: could not read what %s was last told - leaving it alone this run: %s", is.Key, safelog.Line(err.Error()))
			return ref("error", "could not read what it was last told, so it was left alone")
		}
	}
	hash := tf.Hash(a)
	plan, why := planAssess(is, prev, tf.Deck, hash)
	logf("assess: %s: %s", a.Slug, why)
	tier, twhy := jira.AssessTier(a.Severity, a.Lead)
	if is != nil && !is.IsDone() && (!forReal || !gateClosed) {
		raiseIfDue(ctx, c, prio, *is, tier, twhy, forReal)
	}
	switch plan {
	case asNothing:
		return ref("unchanged", "")
	case asClosed:
		return ref("resolved-earlier", "")
	}
	if !forReal {
		if plan == asComment {
			return ref("would-comment", "")
		}
		// stdout: the operator reads each ticket before the first real run.
		fmt.Printf("===== would create (priority %s)\nsummary: %s\nlabels: %s\n%s\n\n", priorityWords(tier), assessSummary(a),
			strings.Join(assessLabels(a), ", "), assessBody(tf, a, now))
		return ticketref.Ref{Action: "would-create"}
	}
	if gateClosed {
		if plan == asCreate {
			return ticketref.Ref{Action: "gate-closed"}
		}
		return ref("gate-closed", "")
	}
	st := assessTicketState{Hash: hash, Deck: tf.Deck, PostedAt: now.UTC()}
	if plan == asComment {
		text := fmt.Sprintf("This is still on the top list in the %s assessment. The facts now:\n\n", wikiEscape(tf.Month)) + assessFacts(tf, a) +
			"\nPosted by the fleet's assess lane. It never closes the ticket: close it when the work is done."
		if err := c.AddComment(ctx, is.Key, text); err != nil {
			logf("WARNING: commenting on %s: %s", is.Key, safelog.Line(err.Error()))
			return ref("error", "the comment was refused")
		}
		if err := c.SetProperty(ctx, is.Key, assessPropKey, st); err != nil {
			logf("WARNING: could not record the facts on %s: %s", is.Key, safelog.Line(err.Error()))
		}
		logf("commented on %s", is.Key)
		return ref("commented", "")
	}
	res, err := c.CreateIssue(ctx, jira.IssueRequest{
		ProjectKey: cfg.JiraProjectKey, IssueType: cfg.JiraIssueType,
		Summary: assessSummary(a), Description: assessBody(tf, a, now),
		Labels: assessLabels(a), Priority: prio.Name(tier),
	})
	var cont *jira.ContinuationError
	if errors.As(err, &cont) {
		logf("WARNING: %s", safelog.Line(err.Error()))
		err = nil
	}
	if err != nil {
		logf("WARNING: %s: Jira refused the ticket: %s", a.Slug, safelog.Line(err.Error()))
		return ticketref.Ref{Action: "error", Note: "Jira refused to create it"}
	}
	logPriority(res)
	if err := c.SetProperty(ctx, res.Key, assessPropKey, st); err != nil {
		logf("WARNING: could not record the facts on %s - a second run on this deck will comment: %s", res.Key, safelog.Line(err.Error()))
	}
	if is != nil {
		if err := c.LinkIssues(ctx, jira.RelatesLink, res.Key, is.Key); err != nil {
			logf("WARNING: %s follows %s, but the Jira link was refused: %s", res.Key, is.Key, safelog.Line(err.Error()))
		}
	}
	logf("filed %s", res.Key)
	return ticketref.Ref{Action: "created", Key: res.Key, URL: c.BrowseURL(res.Key)}
}

func assessLabels(a asticket.Action) []string {
	return []string{"cti-agent", assessLabel, assessActionLabel(a.Slug), jira.RemediationLabel}
}

func assessSummary(a asticket.Action) string {
	return oneLine("Compromise assessment: "+a.Title, 240)
}

// assessBody is the ticket's text.
func assessBody(tf asticket.File, a asticket.Action, now time.Time) string {
	return assessFacts(tf, a) + fmt.Sprintf("\nFiled by the fleet's assess lane on %s. If the next assessment still lists this, the fleet comments here with the new counts. "+
		"It never closes the ticket: close it when the work is done.", now.UTC().Format("2006-01-02"))
}

// assessFacts is what to do and why, then the findings.
// Everything in it came from an outside document or a model, so all of it is
// escaped.
func assessFacts(tf asticket.File, a asticket.Action) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*What to do:* %s\n", wikiEscape(a.Title))
	if a.Why != "" {
		fmt.Fprintf(&b, "*Why:* %s\n", wikiEscape(a.Why))
	}
	by := "by points (severity, exposure, signs of compromise)"
	if tf.ByAI {
		by = "by AI from the assessor's counts, checked by code"
	}
	fmt.Fprintf(&b, "*Priority this month:* number %d on the list, ranked %s.\n", a.Place, by)
	if a.Lead {
		b.WriteString("*Possible sign of compromise:* check who is behind it before you clean it up, and tell the security team what you find.\n")
	}
	fmt.Fprintf(&b, "\nh3. What the %s assessment found (%s)\n", wikiEscape(tf.Month), wikiEscape(tf.Assessor))
	b.WriteString("||ID||Severity||Finding||Count||Change||CrowdStrike now||\n")
	cell := func(s string) string {
		if s = wikiEscape(s); s == "" {
			return " "
		}
		return s
	}
	for _, x := range a.Findings {
		fmt.Fprintf(&b, "|%s|%s|%s|%s|%s|%s|\n", wikiEscape(x.ID), wikiEscape(x.Severity), wikiEscape(x.Text), wikiEscape(x.Count),
			cell(strings.Trim(x.Change, "() ")), wikiEscape(x.Now))
	}
	if a.More > 0 {
		fmt.Fprintf(&b, "\nAnd %d more findings of the same kind, in the deck.\n", a.More)
	}
	b.WriteString("\nCounts are the assessor's, from the deck. \"Not measured\" means nobody knows, not that it is fixed.\n")
	if len(a.Advice) > 0 {
		b.WriteString("\nh3. What the assessor recommends\n")
		for _, t := range a.Advice {
			fmt.Fprintf(&b, "* %s\n", wikiEscape(t))
		}
	}
	b.WriteString("\nh3. Where the details are\n")
	b.WriteString("This ticket holds counts only. The hosts, accounts and resources behind them are in the CrowdStrike console, or ask the security team.\n")
	if u := asticket.SafeDeckURL(tf.DeckURL); u != "" {
		fmt.Fprintf(&b, "[Open the full assessment deck in SharePoint|%s] (for people with access to that site)\n", u)
	}
	return b.String()
}
