// Package render writes the lane's one email per deck: the executive summary
// as the body (HTML and text) and the full brief as an HTML attachment, both
// from the same Input, so they never disagree.
//
// Counts only (design Q9): the body and the brief carry finding IDs, counts,
// severities and short summaries with quoted names, domains, addresses and
// host-like names replaced (rank.Summarize). No host, user or resource lists.
package render

import (
	"fmt"
	"html"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/judge"
	"github.com/zany2dmax/cti-agent/internal/assess/live"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
	"github.com/zany2dmax/cti-agent/internal/assess/validate"
	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

// Input is everything one email is made from.
type Input struct {
	Deck       deck.Deck
	Prev       *deck.Deck // the last mailed deck's findings; nil on the first month
	Problems   []validate.Problem
	Candidates []rank.Candidate // scored, best first
	Leads      []rank.Lead
	Live       *live.Result  // the deck's numbers beside CrowdStrike's; nil when it was not asked
	LiveWhy    string        // why it was not asked
	Choice     *judge.Choice // the AI's top list, checked; nil when the score's order stands
	ChoiceWhy  string        // why there is none
	TopN       int
	FileName   string                   // the deck's file name, shown in the brief
	DeckURL    string                   // the deck's web address on SharePoint; "" when unknown
	Tickets    bool                     // the top list is filed in Jira; false: it is a preview
	Refs       map[string]ticketref.Ref // what the Jira step did with each action; an absent one is "status unavailable"
	Assessor   string                   // ASSESS_ASSESSOR; "Assessor" when unset
	Org        string
	Generated  time.Time
	Credit     string // emailkit.Credit, HTML
	CreditText string // emailkit.CreditText

	names map[string]string // slugs(in), worked out once for a whole page
}

// maxChanges is the rows on each side of "What changed".
const maxChanges = 7

// minChange is the smallest change "What changed" lists: 2 -> 3 is +50% and
// says nothing. maxPerArea keeps one area with many rows from filling a side.
const (
	minChange  = 5
	maxPerArea = 2
)

const smallChanges = "Not a full list: changes under 5, and smaller ones, are left out. The brief has every count."

// maxIDs is how many finding IDs the summary shows for one action.
const maxIDs = 5

func (in Input) assessor() string {
	if a := strings.TrimSpace(in.Assessor); a != "" {
		return a
	}
	return "Assessor"
}

// month is "January 2027" from the report date, else the pull date.
func (in Input) month() string {
	for _, s := range []string{in.Deck.ReportDate, in.Deck.CurrentPull} {
		if t, err := time.Parse("January 2, 2006", s); err == nil {
			return t.Format("January 2006")
		}
	}
	return "this month"
}

func short(s string) string {
	if t, err := time.Parse("January 2, 2006", s); err == nil {
		return t.Format("2 Jan 2006")
	}
	if s == "" {
		return "unknown"
	}
	return s
}

// Open counts open (not resolved) lettered items by severity.
func Open(d deck.Deck) map[string]int {
	out := map[string]int{}
	for _, s := range d.Sections {
		for _, it := range s.Items {
			if !it.Resolved {
				out[it.Severity]++
			}
		}
	}
	return out
}

// Subject is the email's subject line.
func Subject(in Input) string {
	open := Open(in.Deck)
	risk := in.Deck.RiskLevel
	if risk == "" {
		risk = "unread"
	}
	s := fmt.Sprintf("Compromise assessment (%s), %s: risk %s, %s open", in.assessor(), in.month(), risk, highs(open))
	if n := validate.Inconsistencies(in.Problems); n > 0 {
		s += fmt.Sprintf(", %d deck problem%s", n, plural(n))
	}
	return s
}

// highs is "29 High", or "3 High or Critical" when there is a Critical.
func highs(open map[string]int) string {
	if open[deck.Critical] > 0 {
		return fmt.Sprintf("%d High or Critical", open[deck.High]+open[deck.Critical])
	}
	return fmt.Sprintf("%d High", open[deck.High])
}

// noLeads is what to say when there is no lead: "none" only if the deck was
// read.
func noLeads(d deck.Deck) string {
	if len(d.Areas) == 0 || len(d.Sections) == 0 {
		return "Not known: the deck could not be read in full."
	}
	return "None found in this deck."
}

const namesNote = "Counts only; names are replaced where the lane recognizes them."

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// Change is one row of "What changed".
type Change struct {
	Label    string
	Previous int
	Current  int
}

// Changes are the biggest falls (better) and rises (worse) in the trend
// tables, at most maxChanges each. The order weighs the change against the
// square root of the count before, so that neither a small count that doubled
// nor a huge one that barely moved comes first on that alone.
func Changes(d deck.Deck) (better, worse []Change) {
	type row struct {
		c      Change
		area   string
		weight float64
		rel    float64
	}
	var down, up []row
	for _, a := range d.Areas {
		for _, m := range a.Metrics {
			size := math.Abs(float64(m.Delta()))
			if size < minChange {
				continue
			}
			label := m.Name
			if len(a.Metrics) == 1 {
				label = a.Name
			}
			// The names in a trend table are the assessor's own words too.
			r := row{Change{rank.Label(label), m.Previous, m.Current}, a.ID,
				size / math.Sqrt(math.Max(float64(m.Previous), 1)), size / math.Max(float64(m.Previous), 1)}
			if m.Delta() < 0 {
				down = append(down, r)
			} else {
				up = append(up, r)
			}
		}
	}
	pick := func(rs []row) []Change {
		// Within an area the relative change decides: its rows often count
		// parts of one total, and the total would hide the part that moved.
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].rel > rs[j].rel })
		perArea := map[string]int{}
		var kept []row
		for _, r := range rs {
			if perArea[r.area]++; perArea[r.area] <= maxPerArea {
				kept = append(kept, r)
			}
		}
		rs = kept
		sort.SliceStable(rs, func(i, j int) bool {
			if rs[i].weight != rs[j].weight {
				return rs[i].weight > rs[j].weight
			}
			return rs[i].c.Label < rs[j].c.Label
		})
		var out []Change
		for i := 0; i < len(rs) && i < maxChanges; i++ {
			out = append(out, rs[i].c)
		}
		return out
	}
	return pick(down), pick(up)
}

// tagged are the open items tagged NEW and the items tagged RESOLVED.
func tagged(d deck.Deck) (news, resolved []string) {
	for _, s := range d.Sections {
		for _, it := range s.Items {
			k := deck.Key(s.ID, it.Letter)
			if it.Resolved {
				resolved = append(resolved, k)
			} else if it.New {
				news = append(news, k)
			}
		}
	}
	return news, resolved
}

// serious are the open Critical and High candidates, best first.
func serious(cs []rank.Candidate) []rank.Candidate {
	var out []rank.Candidate
	for _, c := range cs {
		if c.Severity == deck.Critical || c.Severity == deck.High {
			out = append(out, c)
		}
	}
	return out
}

func count(n *int) string {
	if n == nil {
		return "—"
	}
	return deck.Itoa(*n)
}

func delta(n *int) string {
	switch {
	case n == nil || *n == 0:
		return ""
	case *n > 0:
		return fmt.Sprintf(" (up %s)", deck.Itoa(*n))
	default:
		return fmt.Sprintf(" (down %s)", deck.Itoa(-*n))
	}
}

func rating(sev string) string {
	if sev == "" {
		return "none given"
	}
	return strings.ToUpper(sev[:1]) + strings.ToLower(sev[1:])
}

func aiRead(d deck.Deck) int {
	n := 0
	for _, s := range d.Sections {
		if s.AIRead {
			n++
		}
	}
	return n
}

func unread(ps []validate.Problem) int {
	n := 0
	for _, p := range ps {
		if p.Kind == validate.KindUnread {
			n++
		}
	}
	return n
}

// problemsLine is the one line on what is wrong with the deck.
func problemsLine(in Input) string {
	n := validate.Inconsistencies(in.Problems)
	var parts []string
	if n == 0 {
		parts = append(parts, "no inconsistencies found")
	} else {
		var ds []string
		for _, p := range in.Problems {
			if p.Kind != validate.KindUnread && len(ds) < 3 {
				ds = append(ds, p.Detail)
			}
		}
		more := ""
		if n > len(ds) {
			more = fmt.Sprintf("; %d more", n-len(ds))
		}
		parts = append(parts, fmt.Sprintf("%d inconsistenc%s (%s%s)", n, map[bool]string{true: "y", false: "ies"}[n == 1], strings.Join(ds, "; "), more))
	}
	if u := unread(in.Problems); u > 0 {
		parts = append(parts, fmt.Sprintf("%d part%s the lane could not read", u, plural(u)))
	}
	if a := aiRead(in.Deck); a > 0 {
		parts = append(parts, fmt.Sprintf("%d slide%s read by AI", a, plural(a)))
	}
	return strings.Join(parts, ", ") + ". Details in the attached brief."
}

const briefNote = "The full brief, with every finding, goes to the security team as an attachment, in HTML and as a PDF."

func esc(s string) string { return html.EscapeString(s) }
