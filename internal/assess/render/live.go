package render

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/live"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
	"github.com/zany2dmax/cti-agent/internal/emailkit"
)

const liveTitle = "Checked against CrowdStrike"

// maxMoves is how many numbers the email names on each side.
const maxMoves = 3

func taken(r *live.Result) string { return r.Taken.UTC().Format("2 Jan 2006") }

// liveLines are the email's few lines on the comparison, as plain text.
func liveLines(in Input) []string {
	r := in.Live
	t := r.Tally()
	all := 0
	for _, n := range t {
		all += n
	}
	var out []string
	if compared := t[live.Same] + t[live.Higher] + t[live.Lower] + t[live.Failing] + t[live.Passing]; compared == 0 {
		out = append(out, fmt.Sprintf("None of the deck's %d numbers could be compared on %s.", all, taken(r)))
	} else {
		s := fmt.Sprintf("%d of the deck's %d numbers were compared on %s (the deck's data is from %s): %d unchanged, %d higher now, %d lower",
			compared, all, taken(r), short(in.Deck.CurrentPull), t[live.Same]+t[live.Failing], t[live.Higher], t[live.Lower])
		if n := t[live.Passing]; n > 0 {
			s += fmt.Sprintf(", %d setting%s now passing", n, plural(n))
		}
		out = append(out, s+".")
	}
	up, down := moves(r)
	if len(up) > 0 {
		out = append(out, "Biggest rises since the deck: "+strings.Join(up, "; ")+".")
	}
	if len(down) > 0 {
		out = append(out, "Biggest falls since the deck: "+strings.Join(down, "; ")+".")
	}
	var not []string
	for _, x := range []struct {
		s    live.State
		what string
	}{
		{live.NotMeasured, "with no current reading (a stale check, or one that looked at nothing)"},
		{live.NotMatched, "with no CrowdStrike rule found by its wording"},
		{live.NoSource, "the fleet has no access to"},
		{live.NotComparable, "where the assessor's filter is not known"},
		{live.NotRead, "CrowdStrike did not answer for"},
	} {
		if n := t[x.s]; n > 0 {
			not = append(not, fmt.Sprintf("%d %s", n, x.what))
		}
	}
	if len(not) > 0 {
		out = append(out, "Not compared, which does not mean fixed: "+strings.Join(not, "; ")+".")
	}
	if n := t[live.Approximate]; n > 0 {
		out = append(out, fmt.Sprintf("%d endpoint count%s approximate: CrowdStrike's number is in the brief, by our own definition.", n, map[bool]string{true: " is", false: "s are"}[n == 1]))
	}
	if v := r.Vulns; v != nil {
		out = append(out, fmt.Sprintf("Open vulnerabilities rated Critical: %s by CrowdStrike's own rating, %s by CVSS. Of any rating, %s are on CISA's known-exploited list.",
			deck.Itoa(v.CriticalExPRT), deck.Itoa(v.CriticalCVSS), deck.Itoa(v.KEV)))
	}
	for _, src := range failed(r) {
		out = append(out, fmt.Sprintf("Could not be read: %s (%s).", src, r.Failed[src]))
	}
	return out
}

func failed(r *live.Result) []string {
	var out []string
	for s := range r.Failed {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// moves are the numbers that moved most since the deck, weighed as
// "What changed" is, small ones left out.
func moves(r *live.Result) (up, down []string) {
	type move struct {
		text   string
		weight float64
	}
	var ups, downs []move
	for _, n := range r.Numbers {
		if n.Total || n.Deck == nil || n.Live == nil || !n.State.Compared() {
			continue
		}
		by := float64(*n.Live - *n.Deck)
		if math.Abs(by) < minChange {
			continue
		}
		m := move{fmt.Sprintf("%s (%s) %s to %s", ruleName(n), n.ID, deck.Itoa(*n.Deck), deck.Itoa(*n.Live)),
			math.Abs(by) / math.Sqrt(math.Max(float64(*n.Deck), 1))}
		if by > 0 {
			ups = append(ups, m)
		} else {
			downs = append(downs, m)
		}
	}
	pick := func(ms []move) []string {
		sort.SliceStable(ms, func(i, j int) bool { return ms[i].weight > ms[j].weight })
		var out []string
		for i := 0; i < len(ms) && i < maxMoves; i++ {
			out = append(out, ms[i].text)
		}
		return out
	}
	return pick(ups), pick(downs)
}

// ruleName is the rule's name with anything that looks like a name of ours
// replaced: a custom rule can be called anything.
func ruleName(n live.Number) string { return rank.Redact(n.Name) }

// now says where an action's findings stand in CrowdStrike.
func now(in Input, c rank.Candidate) string {
	if in.Live == nil {
		return "not checked"
	}
	if len(c.Members) > 0 {
		return in.Live.Now(c.Members)
	}
	return in.Live.Now([]string{c.Key})
}

// coverage says what checked this deck.
func coverage(in Input) string {
	if in.Live == nil {
		why := in.LiveWhy
		if why == "" {
			why = "it was not asked"
		}
		return "The numbers were not checked against CrowdStrike: " + why + ". Every count here is the assessor's."
	}
	return "Counts are the assessor's; CrowdStrike's are beside them where it has one. Entra and Azure have not been asked directly."
}

// liveTable is the brief's full comparison, a row for every number.
func liveTable(b *strings.Builder, in Input) {
	emailkit.Section(b, "Every number against CrowdStrike", emailkit.Navy)
	r := in.Live
	if r == nil {
		emailkit.Item(b, coverage(in))
		return
	}
	for _, l := range liveLines(in) {
		emailkit.Item(b, l)
	}
	finding := map[string]string{}
	for _, sec := range in.Deck.Sections {
		for _, it := range sec.Items {
			finding[deck.Key(sec.ID, it.Letter)] = summaryOf(it)
		}
	}
	var rows [][]string
	for _, n := range r.Numbers {
		was := count(n.Deck)
		if n.Deck == nil {
			was = "fails"
		}
		name := esc(ruleName(n))
		if n.Name == "—" && finding[n.ID] != "" {
			name = "<i>" + esc(finding[n.ID]) + "</i>"
		}
		if n.Total {
			name = "<i>" + name + ", total</i>"
		}
		rows = append(rows, []string{esc(n.ID), name, esc(was), esc(count(n.Live)), esc(string(n.State)), esc(n.Note)})
	}
	table(b, []string{"ID", "CrowdStrike rule, or trend row", "Deck", "Now", "Result", "Note"}, rows)
	emailkit.Item(b, "Rules are matched to findings by wording, so read the rule's name before acting on a row. In italics: the deck's own words, where no rule was found, and area totals.")
}
