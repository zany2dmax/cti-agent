// Package validate checks a parsed deck against itself: a trend row whose
// printed change does not match its numbers, a number word that disagrees
// with its digits ("Five (7)"), a number of checks that disagrees with the
// findings listed, and an active-findings total that disagrees with the areas listed.
// Each problem is one line for the brief; none stops the run.
package validate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
)

// Problem is one inconsistency in the deck, or one thing it could not read.
type Problem struct {
	ID     string `json:"id,omitempty"`
	Slide  int    `json:"slide,omitempty"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// Kinds of problem.
const (
	KindChange    = "trend change"
	KindWordDigit = "word vs digits"
	KindTotal     = "total"
	KindUnread    = "unread"
)

// Check returns the deck's problems, by finding ID.
func Check(d deck.Deck) []Problem {
	var out []Problem
	for _, a := range d.Areas {
		for _, m := range a.Metrics {
			if p, ok := changeProblem(a, m); ok {
				out = append(out, p)
			}
		}
	}
	listed, pairs := map[string]int{}, map[string]int{}
	for _, s := range d.Sections {
		for _, it := range s.Items {
			if !it.Resolved {
				listed[s.AreaID()]++
				if _, _, ok := deck.Either(it.Text); ok {
					pairs[s.AreaID()]++ // "Inbound/Outbound Filters" may be two checks
				}
			}
			for _, mm := range it.WordDigit {
				out = append(out, Problem{ID: deck.Key(s.ID, it.Letter), Slide: s.Slide, Kind: KindWordDigit,
					Detail: fmt.Sprintf("%q: the word says %d, the digits %d", mm.Text, mm.Word, mm.Digits)})
			}
		}
		for _, mm := range deck.WordDigitMismatches(s.Text) {
			out = append(out, Problem{ID: s.ID, Slide: s.Slide, Kind: KindWordDigit,
				Detail: fmt.Sprintf("%q: the word says %d, the digits %d", mm.Text, mm.Word, mm.Digits)})
		}
	}
	for _, a := range d.Areas {
		// Only areas that count checks: one finding is one check there. The
		// cloud areas count affected resources instead.
		n := listed[a.ID]
		if n > 0 && len(a.Metrics) == 1 && strings.EqualFold(a.Metrics[0].Name, "Total Number of Checks") &&
			(a.Metrics[0].Current < n || a.Metrics[0].Current > n+pairs[a.ID]) {
			out = append(out, Problem{ID: a.ID, Slide: a.Slide, Kind: KindTotal,
				Detail: fmt.Sprintf("%s: the trend table says %d checks, the finding slides list %d", rank.Label(a.Name), a.Metrics[0].Current, n)})
		}
	}
	if d.ActiveFindings > 0 && len(d.Areas) > 0 && d.ActiveFindings != len(d.Areas) {
		out = append(out, Problem{Kind: KindTotal,
			Detail: fmt.Sprintf("the deck says %d active findings but its trend tables list %d areas", d.ActiveFindings, len(d.Areas))})
	}
	for _, u := range d.Unread {
		out = append(out, Problem{ID: u.ID, Slide: u.Slide, Kind: KindUnread, Detail: u.Reason})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ID == "" || out[j].ID == "" {
			return out[i].ID != "" && out[j].ID == ""
		}
		return deck.IDLess(out[i].ID, out[j].ID)
	})
	return out
}

// changeProblem compares the printed change with previous and current. The
// deck prints it unsigned, with "-" for none.
func changeProblem(a deck.Area, m deck.Metric) (Problem, bool) {
	if m.New {
		return Problem{}, false // no previous count to check against
	}
	delta := m.Delta()
	if delta < 0 {
		delta = -delta
	}
	printed := strings.TrimSpace(m.Change)
	want := 0
	if printed != "-" && printed != "" {
		n, ok := atoi(strings.TrimLeft(printed, "+-−"))
		if !ok {
			return Problem{ID: a.ID, Slide: a.Slide, Kind: KindChange,
				Detail: fmt.Sprintf("%s: the change %q is not a number", label(a, m), rank.Label(printed))}, true
		}
		want = n
	}
	if want == delta {
		return Problem{}, false
	}
	shown := rank.Label(printed)
	if shown == "-" || shown == "" {
		shown = "no change"
	}
	return Problem{ID: a.ID, Slide: a.Slide, Kind: KindChange,
		Detail: fmt.Sprintf("%s: %s -> %s is shown as %s", label(a, m), deck.Itoa(m.Previous), deck.Itoa(m.Current), shown)}, true
}

func atoi(s string) (int, bool) {
	s = strings.ReplaceAll(s, ",", "")
	if s == "" {
		return 0, false
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int(r-'0')
	}
	return n, true
}

// Inconsistencies counts the problems that are the deck disagreeing with
// itself, leaving out what the parser could not read.
func Inconsistencies(ps []Problem) int {
	n := 0
	for _, p := range ps {
		if p.Kind != KindUnread {
			n++
		}
	}
	return n
}

// label names a trend row: the area, and the metric when the area has more
// than one or the metric says more than "Total Number of ...". The details
// go in the email, so the names in it are replaced.
func label(a deck.Area, m deck.Metric) string {
	if a.Name == "" || (len(a.Metrics) <= 1 && strings.HasPrefix(strings.ToLower(m.Name), "total number of")) {
		if a.Name != "" {
			return rank.Label(a.Name)
		}
		return rank.Label(m.Name)
	}
	return rank.Label(a.Name + ", " + m.Name)
}
