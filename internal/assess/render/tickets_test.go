package render

import (
	"encoding/json"
	"strings"
	"testing"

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
