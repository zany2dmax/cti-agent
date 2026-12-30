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

// Brief is the full brief, the attachment: every finding with its count,
// change, severity and score, the trend tables, and every problem.
func Brief(in Input) string {
	d := in.Deck
	var b strings.Builder
	title := fmt.Sprintf("Compromise assessment, %s: full brief", in.month())
	sub := fmt.Sprintf("%s. %s deck of %s; data pulled %s, compared with %s.", in.FileName, in.assessor(), short(d.ReportDate),
		short(d.CurrentPull), short(d.PreviousPull))
	emailkit.Open(&b, title, in.Org, strings.ToUpper(title), sub)
	risk := d.RiskLevel
	if risk == "" {
		risk = "not read"
	}
	emailkit.Lead(&b, toneFor(d.RiskLevel), fmt.Sprintf("<b>Risk level: %s.</b> %d finding areas, %d finding slides, %d slides in all. %s",
		esc(risk), len(d.Areas), len(d.Sections), d.Slides, esc(namesNote)))

	emailkit.BodyOpen(&b)
	var rows [][]string
	choiceTable(&b, in)
	emailkit.Section(&b, fmt.Sprintf("Top %d preview, by points", in.TopN), emailkit.Navy)
	for i, c := range byPoints(in) {
		rows = append(rows, []string{fmt.Sprint(i + 1), esc(c.IDs(0)), esc(c.Summary), fmt.Sprint(c.Score), esc(strings.Join(c.Reasons, ", ")), esc(now(in, c)), "not filed"})
	}
	table(&b, []string{"#", "IDs", "Action", "Score", "Why", "CrowdStrike now", "Ticket"}, rows)
	if in.Choice == nil {
		for _, l := range topList(in).lines(in, true) {
			emailkit.Item(&b, esc(l))
		}
	}

	emailkit.Section(&b, "Possible signs of compromise", emailkit.Red.Fg)
	rows = nil
	for _, l := range in.Leads {
		req := ""
		if l.Required {
			req = " (always in the top list)"
		}
		rows = append(rows, []string{esc(l.Key), esc(l.Label + req), esc(count(l.Count) + delta(l.Delta)), esc(rating(l.Severity))})
	}
	if len(rows) == 0 {
		emailkit.Item(&b, noLeads(d))
	} else {
		table(&b, []string{"ID", "Lead", "Count", "Rating"}, rows)
	}

	emailkit.Section(&b, "Every finding", emailkit.Navy)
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
	table(&b, []string{"ID", "Severity", "Finding", "Count", "Change"}, rows)

	liveTable(&b, in)

	emailkit.Section(&b, "Trend tables", emailkit.Navy)
	rows = nil
	for _, a := range d.Areas {
		for i, m := range a.Metrics {
			id, name := "", ""
			if i == 0 {
				id, name = a.ID, a.Name
			}
			rows = append(rows, []string{esc(id), esc(name), esc(m.Name), esc(previous(m)), esc(deck.Itoa(m.Current)), esc(signed(m.Delta()))})
		}
	}
	table(&b, []string{"#", "Area", "Metric", "Previous", "Current", "Change"}, rows)

	emailkit.Section(&b, "Deck problems", emailkit.Amber.Fg)
	if len(in.Problems) == 0 {
		emailkit.Item(&b, "None found.")
	} else {
		rows = nil
		for _, p := range in.Problems {
			where := p.ID
			if p.Slide > 0 {
				where = strings.TrimSpace(fmt.Sprintf("%s slide %d", p.ID, p.Slide))
			}
			rows = append(rows, []string{esc(where), esc(p.Kind), esc(p.Detail)})
		}
		table(&b, []string{"Where", "Kind", "Detail"}, rows)
	}
	emailkit.Section(&b, "Coverage", emailkit.Navy)
	emailkit.Item(&b, coverage(in))
	emailkit.BodyClose(&b)
	emailkit.Foot(&b, esc(fmt.Sprintf("Generated %s. Summaries replace quoted names, domains, addresses and host-like names; a plain unquoted name can still pass.", in.Generated.UTC().Format("2006-01-02 15:04 UTC"))), in.Credit)
	return b.String()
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
