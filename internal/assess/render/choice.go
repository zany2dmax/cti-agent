package render

import (
	"fmt"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/assess/judge"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
	"github.com/zany2dmax/cti-agent/internal/emailkit"
)

// place is one row of the top list.
type place struct {
	c      rank.Candidate
	score  int // its place by points alone, from 1
	reason string
	facts  []string
}

type list10 struct {
	places  []place
	instead []place          // in the points' top list, but not in the AI's
	cleared []rank.Candidate // left out: CrowdStrike reads them as clear
}

func actions(in Input) (pool, cleared []rank.Candidate) {
	return judge.Pool(rank.Group(in.Candidates), in.Live)
}

// byPoints is the top N by the code score: related findings joined, what
// CrowdStrike reads as clear left out.
func byPoints(in Input) []rank.Candidate {
	pool, _ := actions(in)
	return rank.Top(pool, in.TopN)
}

// topList is the month's top N: the AI's choice when there is one, else the
// points' order.
func topList(in Input) list10 {
	pool, cleared := actions(in)
	out := list10{cleared: cleared}
	at := map[string]place{}
	for i, c := range pool {
		at[c.ID()] = place{c: c, score: i + 1}
	}
	points := rank.Top(pool, in.TopN)
	if in.Choice == nil {
		for _, c := range points {
			out.places = append(out.places, at[c.ID()])
		}
		return out
	}
	chosen := map[string]bool{}
	for _, p := range in.Choice.Picks {
		if x, ok := at[p.ID]; ok {
			x.reason, x.facts = p.Reason, p.Facts
			out.places = append(out.places, x)
			chosen[p.ID] = true
		}
	}
	for _, c := range points {
		if !chosen[c.ID()] {
			out.instead = append(out.instead, at[c.ID()])
		}
	}
	return out
}

// name is an action's short name.
func (p place) name() string {
	if p.c.Action != "" {
		return p.c.Action
	}
	return p.c.Summary
}

// maxCleared is how many left-out actions the email names; the brief has all.
const maxCleared = 5

// lines say how the list was made, as plain text.
func (l list10) lines(in Input, brief bool) []string {
	var out []string
	if in.Choice != nil {
		out = append(out, "Chosen and ordered by AI from the actions with the most points (severity, exposure, signs of compromise). It saw counts only; code checked its picks and the numbers in its reasons, not its judgement.")
		if len(l.instead) > 0 {
			var parts []string
			for _, p := range l.instead {
				parts = append(parts, fmt.Sprintf("%s (place %d)", p.name(), p.score))
			}
			out = append(out, "By points alone the list would also have had: "+strings.Join(parts, "; ")+".")
		} else {
			out = append(out, "By points alone the list would have had the same actions.")
		}
		if u := in.Choice.Unsure; u != "" {
			out = append(out, "The AI's closest call: "+u)
		}
	} else {
		why := in.ChoiceWhy
		if why == "" {
			why = "it was not asked"
		}
		out = append(out, "Ranked by points (severity, exposure, signs of compromise), not by AI: "+why+".")
	}
	if len(l.cleared) > 0 {
		var parts []string
		for i, c := range l.cleared {
			if i == maxCleared && !brief {
				parts = append(parts, fmt.Sprintf("%d more, named in the brief", len(l.cleared)-maxCleared))
				break
			}
			parts = append(parts, fmt.Sprintf("%s [%s]", c.Summary, c.IDs(maxIDs)))
		}
		out = append(out, "Left out because CrowdStrike now shows nothing failing: "+strings.Join(parts, "; ")+".")
	}
	if !in.Tickets {
		return append(out, "Related findings are one action. Tickets are not filed.")
	}
	return append(out, "Related findings are one action, with one ticket. An action that comes back next month updates its open ticket. Open vulnerabilities get none here: the CVE tickets cover them.")
}

// choiceTable is the brief's record of the AI's list: each pick with the
// facts it cites, so a reader can judge the reason.
func choiceTable(b sheet, in Input) {
	ls := topList(in)
	if in.Choice == nil {
		return
	}
	b.section(fmt.Sprintf("Top %d%s, chosen by AI", in.TopN, previewTag(in, " preview")), emailkit.Navy)
	var rows [][]string
	for i, p := range ls.places {
		why := p.reason
		if why == "" {
			why = "By code: " + strings.Join(p.c.Reasons, ", ")
		}
		var facts []string
		for _, f := range p.facts {
			facts = append(facts, esc(f))
		}
		rows = append(rows, []string{fmt.Sprint(i + 1), esc(p.name()), esc(why), strings.Join(facts, "<br>"), fmt.Sprint(p.score)})
	}
	b.table([]string{"#", "Action", "Why", "Facts it cites", "Place by points"}, rows)
	for _, l := range ls.lines(in, true) {
		b.item(l)
	}
}
