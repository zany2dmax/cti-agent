package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/assess/live"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
	"github.com/zany2dmax/cti-agent/internal/assess/ticket"
	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

func ticketInput(t *testing.T) Input {
	in := sampleInput(t)
	in.TopN, in.Tickets, in.DeckURL = 50, true, "https://example.sharepoint.com/sites/x/deck.pptx?web=1"
	return in
}

func TestTheTicketsAreTheEmailsListWithoutTheVulnerabilities(t *testing.T) {
	in := ticketInput(t)
	in.Candidates = append(in.Candidates, rank.Candidate{Key: "9", Area: "Vulnerabilities", Metric: "Critical CVEs",
		Summary: "Critical CVEs: 40", Severity: "High", Theme: rank.ThemeVulns})
	f := Tickets(in)
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	places := topList(in).places
	vulns := 0
	for _, p := range places {
		if covered(p.c) {
			vulns++
		}
	}
	if vulns != 1 || len(f.Actions) != len(places)-1 {
		t.Fatalf("%d actions, %d places, %d about vulnerabilities", len(f.Actions), len(places), vulns)
	}
	seen := map[string]bool{}
	for _, a := range f.Actions {
		if a.Slug == rank.ThemeVulns || seen[a.Slug] || len(a.Findings) == 0 {
			t.Errorf("action %+v", a)
		}
		seen[a.Slug] = true
	}
	if txt := Text(in); !strings.Contains(txt, coveredByCVE) {
		t.Error("the email does not say where the vulnerabilities' tickets are")
	}
}

func TestTheEmailShowsEachKeyAndTheDeckLink(t *testing.T) {
	in := ticketInput(t)
	f := Tickets(in)
	in.Refs = map[string]ticketref.Ref{}
	first := f.Actions[0].Slug
	in.Refs[first] = ticketref.Ref{Key: "SEC-101", URL: "https://example.atlassian.net/browse/SEC-101", Action: "created"}
	html, txt, brief := HTML(in), Text(in), Brief(in)
	for name, s := range map[string]string{"html": html, "text": txt, "brief": brief} {
		if !strings.Contains(s, "SEC-101") || !strings.Contains(s, "https://example.sharepoint.com/sites/x/deck.pptx?web=1") {
			t.Errorf("%s has no key or no deck link", name)
		}
		if !strings.Contains(s, ticket.Unknown) {
			t.Errorf("%s does not say the others are unknown", name)
		}
		for _, bad := range []string{"PREVIEW", "not filed"} {
			if strings.Contains(strings.ToUpper(s), strings.ToUpper(bad)) {
				t.Errorf("%s still says %q", name, bad)
			}
		}
	}
	if !strings.Contains(html, `href="https://example.atlassian.net/browse/SEC-101"`) {
		t.Error("the key is not a link")
	}
	in.DeckURL = "https://example.com/x"
	if strings.Contains(HTML(in), "https://example.com/x") {
		t.Error("an address off SharePoint was linked")
	}
}

func TestTheReportSurvivesARoundTrip(t *testing.T) {
	in := ticketInput(t)
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var back Input
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if HTML(back) != HTML(in) || Text(back) != Text(in) || Brief(back) != Brief(in) {
		t.Error("the stamped email would differ from the one the tickets came from")
	}
}

func TestALoneFindingKeepsItsNameWhenItsLetterAndCountChange(t *testing.T) {
	a := rank.Candidate{Key: "4a.b", Area: "Mail", Summary: "12 mailboxes without auditing"}
	b := rank.Candidate{Key: "4a.f", Area: "Mail", Summary: "9 mailboxes without auditing"}
	c := rank.Candidate{Key: "4a.b", Area: "Mail", Summary: "9 mailboxes with a delegate"}
	if slug(a) != slug(b) || slug(a) == slug(c) {
		t.Errorf("%s %s %s", slug(a), slug(b), slug(c))
	}
}

func TestATicketShowsCrowdStrikesCount(t *testing.T) {
	n := func(i int) *int { return &i }
	in := ticketInput(t)
	in.Live = &live.Result{Numbers: []live.Number{
		{ID: "3b.a", Deck: n(116), Live: n(211), State: live.Higher},
		{ID: "1a.d", Live: n(10), State: live.Same}, {ID: "1a.d", Live: n(2), State: live.Same},
		{ID: "7a.a", Live: n(6), State: live.Same, Skipped: true},
		{ID: "3a.a", State: live.Failing},
		{ID: "26", Name: "Compromised Passwords", State: live.NoSource},
		{ID: "21", Name: "Signing off", Live: n(4), State: live.Approximate}, {ID: "21", Name: "Binding off", Live: n(5), State: live.Approximate},
		{ID: "6b.a", Live: n(0), State: live.Lower},
	}}
	for _, c := range []struct{ key, metric, want string }{
		{"3b.a", "", "211"}, {"1a.d", "", "10 and 2"}, {"7a.a", "", "6 (partly measured)"}, {"3a.a", "", "still open"},
		{"26", "Compromised Passwords", "not measured"}, {"21", "Binding off", "about 5"}, {"6b.a", "", "0"},
	} {
		if got := countNow(in, rank.Candidate{Key: c.key, Metric: c.metric}); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.key, c.metric, got, c.want)
		}
	}
}

// slugOfText is the name the tickets file gives the action that holds text.
func slugOfText(t *testing.T, f ticket.File, text string) string {
	t.Helper()
	for _, a := range f.Actions {
		for _, x := range a.Findings {
			if x.Text == text {
				return a.Slug
			}
		}
	}
	t.Fatalf("no action lists %q", text)
	return ""
}

// Two findings whose words differ only in their numbers had one name, the
// tickets file was refused, and the run stopped before any email.
func TestTwoFindingsWithTheSameWordsGetTwoTickets(t *testing.T) {
	stale := func(key, text string) rank.Candidate {
		return rank.Candidate{Key: key, Area: "Stale Accounts", Severity: "MEDIUM", Summary: text}
	}
	const six, seven = "Six (6) users have not signed in for 90 days", "Seven (7) users have not signed in for 180 days"
	in := ticketInput(t)
	in.Candidates = append(in.Candidates, stale("7a.b", six), stale("7a.c", seven))
	f := Tickets(in)
	if err := f.Validate(); err != nil {
		t.Fatalf("the tickets file is refused: %v", err)
	}
	a, b := slugOfText(t, f, six), slugOfText(t, f, seven)
	if a == b || !strings.HasPrefix(a, slug(stale("", six))+"-") || !strings.HasPrefix(b, slug(stale("", six))+"-") {
		t.Fatalf("names %q and %q", a, b)
	}
	// The email finds each one's ticket under its own name.
	in.Refs = map[string]ticketref.Ref{
		a: {Key: "SEC-201", URL: "https://example.atlassian.net/browse/SEC-201", Action: "created"},
		b: {Key: "SEC-202", URL: "https://example.atlassian.net/browse/SEC-202", Action: "created"},
	}
	if txt := Text(in); !strings.Contains(txt, "SEC-201") || !strings.Contains(txt, "SEC-202") {
		t.Error("the email does not show both tickets")
	}

	// Next month: other counts, other letters, the other one first.
	const nine, thirty = "Nine (9) users have not signed in for 90 days", "Thirty-One (31) users have not signed in for 180 days"
	next := ticketInput(t)
	next.Candidates = append(next.Candidates, stale("7a.a", thirty), stale("7a.e", nine))
	g := Tickets(next)
	if x, y := slugOfText(t, g, nine), slugOfText(t, g, thirty); x != a || y != b {
		t.Errorf("the names moved: %q, %q; were %q, %q", x, y, a, b)
	}

	// The same finding on two slides: still two valid names.
	twice := ticketInput(t)
	twice.Candidates = append(twice.Candidates, stale("7a.b", six), stale("9.a", six))
	h := Tickets(twice)
	if err := h.Validate(); err != nil {
		t.Errorf("a finding listed twice: %v", err)
	}
	if n := len(h.Actions); n != len(f.Actions) {
		t.Errorf("%d actions, want %d", n, len(f.Actions))
	}
}

// The name must not change with the count, whatever the count is. The names
// below are the ones the release before gave, so open tickets are found.
func TestTheNameOfALoneFindingIgnoresEveryCount(t *testing.T) {
	widgets := func(n string) string {
		return slug(rank.Candidate{Area: "Widgets", Summary: n + " widgets have no owner"})
	}
	for _, n := range []string{"Three (3)", "Fourteen (14)", "Fifteen (15)", "Twenty (20)", "Twenty-One (21)", "Twenty\u2011One (21)", "Ninety-Nine (99)", "140"} {
		if got := widgets(n); got != "finding-19e4f621545d" {
			t.Errorf("%s widgets: %s", n, got)
		}
	}
	for want, c := range map[string]rank.Candidate{
		"finding-dec0d7326bb1": {Area: "Mail", Summary: "12 mailboxes without auditing"},
		"finding-80cdab9cbd67": {Area: "Stale Accounts", Summary: "Six (6) users have not signed in for 90 days"},
		"finding-88b7671a740e": {Key: "7", Area: "Password Policy", Metric: "Duplicated Passwords", Summary: "Duplicated Passwords: 85"},
	} {
		if got := slug(c); got != want {
			t.Errorf("%q is now %s, was %s", c.Summary, got, want)
		}
	}
	// A word that only holds a number word is still a word.
	if widgets("Ten (10)") == slug(rank.Candidate{Area: "Widgets", Summary: "Ten (10) tenants have no owner"}) {
		t.Error("a word was taken for a number")
	}
}
