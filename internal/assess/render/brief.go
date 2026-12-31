package render

import (
	"fmt"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
	"github.com/zany2dmax/cti-agent/internal/emailkit"
)

// BriefName is the attachment's file name: assessment-brief-2027-01.html.
func BriefName(in Input) string {
	for _, s := range []string{in.Deck.ReportDate, in.Deck.CurrentPull} {
		if t, err := parseDate(s); err == nil {
			return "assessment-brief-" + t.Format("2006-01") + ".html"
		}
	}
	return "assessment-brief.html"
}

// frame is what goes around the brief's body.
type frame struct {
	title, sub, risk, lead, foot string // plain
}

func frameOf(in Input) frame {
	d := in.Deck
	risk := d.RiskLevel
	if risk == "" {
		risk = "not read"
	}
	return frame{
		title: fmt.Sprintf("Compromise assessment, %s: full brief", in.month()),
		sub: fmt.Sprintf("%s. %s deck of %s; data pulled %s, compared with %s.", in.FileName, in.assessor(), short(d.ReportDate),
			short(d.CurrentPull), short(d.PreviousPull)),
		risk: fmt.Sprintf("Risk level: %s.", risk),
		lead: fmt.Sprintf("%d finding areas, %d finding slides, %d slides in all. %s", len(d.Areas), len(d.Sections), d.Slides, namesNote),
		foot: fmt.Sprintf("Generated %s. Summaries replace quoted names, domains, addresses and host-like names; a plain unquoted name can still pass.",
			in.Generated.UTC().Format("2006-01-02 15:04 UTC")),
	}
}

// Brief is the full brief, the attachment: every finding with its count,
// change, severity and score, the trend tables, and every problem. BriefPDF is
// the same brief as a PDF.
func Brief(in Input) string {
	in.names = slugs(in)
	var b strings.Builder
	f := frameOf(in)
	emailkit.Open(&b, f.title, in.Org, strings.ToUpper(f.title), f.sub)
	emailkit.Lead(&b, toneFor(in.Deck.RiskLevel), fmt.Sprintf("<b>%s</b> %s", esc(f.risk), esc(f.lead))+deckLinkEsc(in))
	emailkit.BodyOpen(&b)
	briefBody(htmlSheet{&b}, in)
	emailkit.BodyClose(&b)
	emailkit.Foot(&b, esc(f.foot), in.Credit)
	return b.String()
}

// sheet is what the brief's body is written on: the HTML file or the PDF. Both
// come from briefBody, so they cannot say different things.
type sheet interface {
	section(title, colour string)         // plain
	item(text string)                     // plain
	table(head []string, rows [][]string) // HTML, escaped by the caller
}

type htmlSheet struct{ b *strings.Builder }

func (h htmlSheet) section(title, colour string)         { emailkit.Section(h.b, title, colour) }
func (h htmlSheet) item(text string)                     { emailkit.Item(h.b, text) }
func (h htmlSheet) table(head []string, rows [][]string) { table(h.b, head, rows) }

func briefBody(b sheet, in Input) {
	d := in.Deck
	var rows [][]string
	choiceTable(b, in)
	b.section(fmt.Sprintf("Top %d%s, by points", in.TopN, previewTag(in, " preview")), emailkit.Navy)
	for i, c := range byPoints(in) {
		rows = append(rows, []string{fmt.Sprint(i + 1), esc(c.IDs(0)), esc(c.Summary), fmt.Sprint(c.Score), esc(strings.Join(c.Reasons, ", ")), esc(now(in, c)), pointsTicket(in, c)})
	}
	b.table([]string{"#", "IDs", "Action", "Score", "Why", "CrowdStrike now", "Ticket"}, rows)
	if in.Choice == nil {
		for _, l := range topList(in).lines(in, true) {
			b.item(l)
		}
	}

	b.section("Possible signs of compromise", emailkit.Red.Fg)
	rows = nil
	for _, l := range in.Leads {
		req := ""
		if l.Required {
			req = " (always in the top list)"
		}
		rows = append(rows, []string{esc(l.Key), esc(l.Label + req), esc(count(l.Count) + delta(l.Delta)), esc(rating(l.Severity))})
	}
	if len(rows) == 0 {
		b.item(noLeads(d))
	} else {
		b.table([]string{"ID", "Lead", "Count", "Rating"}, rows)
	}

	b.section("Every finding", emailkit.Navy)
	rows = nil
	for _, s := range d.Sections {
		ai := ""
		if s.AIRead {
			ai = " <i>(read by AI)</i>"
		}
		if len(s.Items) == 0 {
			rows = append(rows, []string{esc(s.ID), "—", esc(rank.Redact(s.Name)) + ai + " <span style=\"color:" + emailkit.Muted + "\">(counts in the trend table)</span>", "", ""})
			continue
		}
		for _, it := range s.Items {
			tags := ""
			if it.New {
				tags += " NEW"
			}
			if it.Resolved {
				tags += " RESOLVED"
			}
			rows = append(rows, []string{esc(deck.Key(s.ID, it.Letter)), esc(rating(it.Severity) + tags),
				esc(summaryOf(it)) + ai, esc(count(it.Count)), esc(strings.TrimSpace(delta(it.Delta)))})
		}
	}
	b.table([]string{"ID", "Severity", "Finding", "Count", "Change"}, rows)

	liveTable(b, in)

	b.section("Trend tables", emailkit.Navy)
	rows = nil
	for _, a := range d.Areas {
		for i, m := range a.Metrics {
			id, name := "", ""
			if i == 0 {
				id, name = a.ID, rank.Label(a.Name)
			}
			rows = append(rows, []string{esc(id), esc(name), esc(rank.Label(m.Name)), esc(previous(m)), esc(deck.Itoa(m.Current)), esc(signed(m.Delta()))})
		}
	}
	b.table([]string{"#", "Area", "Metric", "Previous", "Current", "Change"}, rows)

	b.section("Deck problems", emailkit.Amber.Fg)
	if len(in.Problems) == 0 {
		b.item("None found.")
	} else {
		rows = nil
		for _, p := range in.Problems {
			where := p.ID
			if p.Slide > 0 {
				where = strings.TrimSpace(fmt.Sprintf("%s slide %d", p.ID, p.Slide))
			}
			rows = append(rows, []string{esc(where), esc(p.Kind), esc(p.Detail)})
		}
		b.table([]string{"Where", "Kind", "Detail"}, rows)
	}
	b.section("Coverage", emailkit.Navy)
	b.item(coverage(in))
}

func previous(m deck.Metric) string {
	if m.New {
		return "none given"
	}
	return deck.Itoa(m.Previous)
}

func signed(n int) string {
	switch {
	case n > 0:
		return "+" + deck.Itoa(n)
	case n < 0:
		return deck.Itoa(n)
	}
	return "-"
}

func summaryOf(it deck.Item) string { return rank.Summarize(it.Text) }

func parseDate(s string) (time.Time, error) { return time.Parse("January 2, 2006", s) }
