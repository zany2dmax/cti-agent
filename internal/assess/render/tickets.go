package render

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/live"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
	"github.com/zany2dmax/cti-agent/internal/assess/ticket"
	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

// coveredByCVE is the ticket cell of the one action that gets no ticket: open
// vulnerabilities have theirs from the CVE lane (design E5).
const coveredByCVE = "in the CVE tickets"

func covered(c rank.Candidate) bool { return c.Action != "" && c.Key == rank.ThemeVulns }

var (
	reDigits = regexp.MustCompile(`[0-9][0-9,.]*`)
	// Every number word the deck reader knows, "twenty-one" as its two words.
	// Up to twelve only, "Fourteen (14) widgets" was another finding when it
	// became fifteen.
	reNumWord = regexp.MustCompile(`\b(?:` + strings.Join(deck.NumberWords(), "|") + `)\b`)
	reNotWord = regexp.MustCompile(`[^a-z]+`)
	// The digits of "Six (6)", which say the count again.
	reCountDigits = regexp.MustCompile(`\(\s*[0-9][0-9,]*\s*\)`)
	reNotWordNum  = regexp.MustCompile(`[^a-z0-9]+`)
)

// findingWords are the area and words a finding on its own is named by.
func findingWords(c rank.Candidate) string {
	words := c.Summary
	if c.Metric != "" {
		words = c.Metric
	}
	return strings.ToLower(c.Area + " " + words)
}

func hashOf(s string, n int) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:n]
}

// slug names an action from month to month. Related findings have their
// theme's name. A finding on its own is named by its words without the numbers,
// not by its ID: the assessor letters the findings afresh in each deck, so the
// same ID can be another finding next month. Singular and plural are not
// folded: "One (1) widget has" and "Two (2) widgets have" are two names.
//
// Two findings can have the same words; slugs tells them apart.
func slug(c rank.Candidate) string {
	if c.Action != "" {
		return c.Key
	}
	s := reNumWord.ReplaceAllString(reDigits.ReplaceAllString(findingWords(c), " "), " ")
	return "finding-" + hashOf(strings.TrimSpace(reNotWord.ReplaceAllString(s, " ")), 12)
}

// apart is what is added to the name of a finding whose words another
// finding has too: its words with the numbers that are not counts, so "for 90
// days" and "for 180 days" differ and stay apart when the counts change.
func apart(c rank.Candidate) string {
	s := reNumWord.ReplaceAllString(reCountDigits.ReplaceAllString(findingWords(c), " "), " ")
	return strings.TrimSpace(reNotWordNum.ReplaceAllString(s, " "))
}

// slugs is every action's name, by Candidate.ID, each one unique. Findings
// on their own that share a name each get an addition that depends on the
// finding alone, not on its place in the list or on what CrowdStrike says
// today, so a name never moves from one finding to another. It is made from
// their words with the numbers kept; from the finding's ID as well if they
// are still the same (a finding listed twice), which lasts until the assessor
// letters them afresh; and from a running number only when even that fails.
func slugs(in Input) map[string]string {
	all := rank.Group(in.Candidates)
	base := make([]string, len(all))
	shared := map[string]int{}
	for i, c := range all {
		base[i] = slug(c)
		shared[base[i]]++
	}
	out, used := map[string]string{}, map[string]bool{}
	// The ones that share a name, in the deck's order so that the last
	// resort gives the same answer on every run.
	type one struct {
		c           rank.Candidate
		name, apart string
	}
	var rest []one
	for i, c := range all {
		if shared[base[i]] == 1 {
			out[c.ID()], used[base[i]] = base[i], true
			continue
		}
		rest = append(rest, one{c, base[i], apart(c)})
	}
	sort.SliceStable(rest, func(i, j int) bool { return deck.IDLess(rest[i].c.Key, rest[j].c.Key) })
	same, next := map[string]int{}, map[string]int{}
	for _, r := range rest {
		same[r.name+"\n"+r.apart]++
	}
	for _, r := range rest {
		s := r.name + "-" + hashOf(r.apart, 8)
		if same[r.name+"\n"+r.apart] > 1 {
			s = r.name + "-" + hashOf(r.apart+"\n"+r.c.ID(), 8)
		}
		for first := s; used[s]; {
			if next[first] == 0 {
				next[first] = 1
			}
			next[first]++
			s = first + "-" + strconv.Itoa(next[first])
		}
		out[r.c.ID()], used[s] = s, true
	}
	return out
}

// slugOf is c's name among this month's actions.
func slugOf(in Input, c rank.Candidate) string {
	names := in.names
	if names == nil {
		names = slugs(in)
	}
	if s, ok := names[c.ID()]; ok {
		return s
	}
	return slug(c)
}

// Tickets is the top list as the Jira step's input, from the same Input as the
// email, so the two never disagree.
func Tickets(in Input) ticket.File {
	f := ticket.File{Schema: ticket.Schema, Generated: in.Generated.UTC(), Month: in.month(), Assessor: in.assessor(),
		DeckURL: in.DeckURL, ByAI: in.Choice != nil}
	for _, s := range []string{in.Deck.ReportDate, in.Deck.CurrentPull, in.FileName} {
		if f.Deck == "" {
			f.Deck = s
		}
	}
	names, listed := slugs(in), map[string]bool{}
	for i, p := range topList(in).places {
		if covered(p.c) {
			continue
		}
		name, ok := names[p.c.ID()]
		if !ok {
			name = slug(p.c)
		}
		if listed[name] {
			continue // two candidates with one ID: the file must stay valid
		}
		listed[name] = true
		a := ticket.Action{Slug: name, Place: i + 1, Title: p.name(), Why: p.reason, Severity: p.c.Severity, Lead: p.c.Lead != ""}
		advised := map[string]bool{}
		for _, m := range membersOf(in, p.c) {
			if len(a.Findings) == ticket.MaxFindings {
				a.More++
				continue
			}
			a.Findings = append(a.Findings, ticket.Finding{ID: m.Key, Severity: rating(m.Severity), Text: m.Summary,
				Count: count(m.Count), Change: strings.TrimSpace(delta(m.Delta)), Now: countNow(in, m)})
			if t := advice(in.Deck, m.Key); t != "" && !advised[t] && len(a.Advice) < ticket.MaxAdvice {
				advised[t] = true
				a.Advice = append(a.Advice, t)
			}
		}
		f.Actions = append(f.Actions, a)
	}
	return f
}

// membersOf are the single findings behind an action, in the deck's order.
func membersOf(in Input, c rank.Candidate) []rank.Candidate {
	want := map[string]bool{}
	for _, k := range c.Members {
		want[k] = true
	}
	var out []rank.Candidate
	for _, m := range in.Candidates {
		if c.Action == "" && m.ID() == c.ID() || c.Action != "" && m.Theme == c.Theme && want[m.Key] {
			out = append(out, m)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return deck.IDLess(out[i].Key, out[j].Key) })
	return out
}

// countNow is one finding's count in CrowdStrike now. A finding can hold
// several numbers; where one has no count, it says so in words.
func countNow(in Input, m rank.Candidate) string {
	word := now(in, m)
	if in.Live == nil {
		return word
	}
	var counts []string
	rest := false
	for _, n := range in.Live.Numbers {
		if n.ID != m.Key || n.Total || m.Metric != "" && !strings.HasSuffix(n.Name, m.Metric) {
			continue
		}
		switch {
		case n.Live != nil && n.State == live.Approximate:
			counts = append(counts, "about "+count(n.Live))
		case n.Live != nil && n.State.Compared():
			counts = append(counts, count(n.Live))
		default:
			rest = true
		}
		rest = rest || n.Skipped
	}
	if len(counts) == 0 {
		return word
	}
	s := strings.Join(counts, " and ")
	if rest {
		s += " (partly measured)"
	}
	return s
}

// maxAdvice is how much of one recommendation a ticket shows, in characters.
const maxAdvice = 500

// advice is what the assessor recommends for a lettered finding, names replaced.
func advice(d deck.Deck, key string) string {
	for _, s := range d.Sections {
		for _, it := range s.Items {
			if deck.Key(s.ID, it.Letter) != key || it.Recommendation == "" {
				continue
			}
			t := []rune(rank.Redact(deck.OneLine(it.Recommendation)))
			if len(t) > maxAdvice {
				t = append(t[:maxAdvice-1], '…')
			}
			return string(t)
		}
	}
	return ""
}

func (in Input) ref(c rank.Candidate) *ticketref.Ref {
	if r, ok := in.Refs[slugOf(in, c)]; ok {
		return &r
	}
	return nil
}

// ticketText is an action's ticket cell as plain text.
func ticketText(in Input, c rank.Candidate) string {
	switch {
	case !in.Tickets:
		return "not filed"
	case covered(c):
		return coveredByCVE
	}
	return ticket.Words(in.ref(c))
}

// ticketEsc is the same cell as HTML, the key a link.
func ticketEsc(in Input, c rank.Candidate) string {
	t := ticketText(in, c)
	if !in.Tickets || covered(c) {
		return esc(t)
	}
	if r := in.ref(c); r != nil {
		if k, u := r.SafeKey(), r.SafeURL(); k != "" && u != "" {
			return `<a href="` + esc(u) + `">` + esc(k) + `</a>` + esc(strings.TrimPrefix(t, k))
		}
	}
	return esc(t)
}

// leadAction is the listed action that holds a lead's finding, if any.
func leadAction(in Input, l rank.Lead) (rank.Candidate, bool) {
	if in.Tickets {
		for _, p := range topList(in).places {
			for _, m := range membersOf(in, p.c) {
				if m.Key == l.Key && (m.Lead == l.Label || m.Metric == "") {
					return p.c, true
				}
			}
		}
	}
	return rank.Candidate{}, false
}

// deckLinkEsc is the line that leads to the deck itself, as HTML; "" when
// SharePoint gave no usable address.
func deckLinkEsc(in Input) string {
	u := ticket.SafeDeckURL(in.DeckURL)
	if u == "" {
		return ""
	}
	return `<br><a href="` + esc(u) + `">` + esc("Open the full "+in.assessor()+" deck in SharePoint") + `</a> ` + esc(deckAccess)
}

const deckAccess = "(for people with access to that site)"

// deckLinkText is the same line as plain text, on its own.
func deckLinkText(in Input) string {
	u := ticket.SafeDeckURL(in.DeckURL)
	if u == "" {
		return ""
	}
	return "The full " + in.assessor() + " deck in SharePoint " + deckAccess + ": " + u
}

func leadTicketEsc(in Input, l rank.Lead) string {
	if c, ok := leadAction(in, l); ok {
		return ticketEsc(in, c)
	}
	return "—"
}

func leadTicketText(in Input, l rank.Lead) string {
	if c, ok := leadAction(in, l); ok {
		return ticketText(in, c)
	}
	return "—"
}

// previewTag marks the list as a preview while nothing is filed.
func previewTag(in Input, tag string) string {
	if in.Tickets {
		return ""
	}
	return tag
}

// pointsTicket is the ticket cell in the points' list, which can hold an
// action the AI left out: that one has no ticket.
func pointsTicket(in Input, c rank.Candidate) string {
	if in.Tickets {
		for _, p := range topList(in).places {
			if p.c.ID() == c.ID() {
				return ticketEsc(in, c)
			}
		}
		return "none: not in the list above"
	}
	return "not filed"
}
