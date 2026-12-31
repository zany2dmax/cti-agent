package render

import (
	"fmt"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
	"github.com/zany2dmax/cti-agent/internal/emailkit"
)

// table writes a body row holding a small table. head and cells are HTML,
// escaped by every caller (renderguard allows it on that basis).
func table(b *strings.Builder, head []string, rows [][]string) {
	fmt.Fprintf(b, `
      <tr><td style="padding:0 0 12px 0">
        <table width="100%%" cellpadding="0" cellspacing="0" role="presentation" style="border-collapse:collapse;font:400 13px/1.45 %s;color:%s">
          <tr>`, emailkit.Font, emailkit.Ink)
	for _, h := range head {
		fmt.Fprintf(b, `<td style="padding:4px 6px;border-bottom:2px solid %s;font-weight:700;color:%s">%s</td>`, emailkit.Rule, emailkit.Soft, h)
	}
	b.WriteString(`</tr>`)
	for _, r := range rows {
		b.WriteString(`
          <tr>`)
		for _, c := range r {
			fmt.Fprintf(b, `<td style="padding:4px 6px;border-bottom:1px solid %s;vertical-align:top">%s</td>`, emailkit.Rule, c)
		}
		b.WriteString(`</tr>`)
	}
	b.WriteString(`
        </table></td></tr>`)
}

func arrow(c Change) string {
	return esc(deck.Itoa(c.Previous)) + " &rarr; <b>" + esc(deck.Itoa(c.Current)) + "</b>"
}

// HTML is the email body: the executive summary.
func HTML(in Input) string {
	in.names = slugs(in)
	d := in.Deck
	var b strings.Builder
	title := fmt.Sprintf("Compromise assessment, %s: executive summary", in.month())
	sub := fmt.Sprintf("%s deck of %s. Data pulled %s, compared with %s.", in.assessor(), short(d.ReportDate), short(d.CurrentPull), short(d.PreviousPull))
	emailkit.Open(&b, title, in.Org, strings.ToUpper(title), sub)

	risk := d.RiskLevel
	if risk == "" {
		risk = "not read"
	}
	lead := fmt.Sprintf("<b>%s risk level: %s</b>, %d finding areas.", esc(in.assessor()), esc(risk), len(d.Areas)) + deckLinkEsc(in)
	emailkit.Lead(&b, toneFor(d.RiskLevel), lead)

	open := Open(d)
	var prevOpen map[string]int
	if in.Prev != nil {
		prevOpen = Open(*in.Prev)
	}
	var tiles []emailkit.Tile
	for _, s := range []struct {
		sev  string
		tone emailkit.Tone
	}{{deck.Critical, emailkit.Red}, {deck.High, emailkit.Red}, {deck.Medium, emailkit.Amber}, {deck.Low, emailkit.Yellow}, {deck.Info, emailkit.Blue}} {
		if s.sev == deck.Critical && open[s.sev] == 0 {
			continue
		}
		tiles = append(tiles, emailkit.Tile{Label: rating(s.sev), N: open[s.sev], Tone: s.tone})
	}
	caption := "Open findings by severity. Identity and endpoint areas carry no severity and are not counted here."
	if prevOpen != nil {
		caption = fmt.Sprintf("Open findings by severity; last month %s, %d Medium, %d Low. Identity and endpoint areas carry no severity.",
			highs(prevOpen), prevOpen[deck.Medium], prevOpen[deck.Low])
	}
	emailkit.Tiles(&b, tiles, esc(caption))

	emailkit.BodyOpen(&b)
	emailkit.Section(&b, "What changed", emailkit.Navy)
	better, worse := Changes(d)
	var rows [][]string
	for i := 0; i < len(better) || i < len(worse); i++ {
		r := []string{"", "", "", ""}
		if i < len(better) {
			r[0], r[1] = esc(better[i].Label), arrow(better[i])
		}
		if i < len(worse) {
			r[2], r[3] = esc(worse[i].Label), arrow(worse[i])
		}
		rows = append(rows, r)
	}
	if len(rows) > 0 {
		table(&b, []string{"Better", "", "Worse", ""}, rows)
	} else {
		emailkit.Item(&b, "No trend count changed by 5 or more.")
	}
	emailkit.Item(&b, smallChanges)
	news, resolved := tagged(d)
	if len(news)+len(resolved) > 0 {
		emailkit.Item(&b, fmt.Sprintf("New this month: %d (%s). Resolved: %d (%s).", len(news), list(news), len(resolved), list(resolved)))
	}
	if ser := serious(rank.Group(in.Candidates)); len(ser) > 0 {
		var parts []string
		for i := 0; i < len(ser) && i < 3; i++ {
			parts = append(parts, ser[i].Summary)
		}
		emailkit.Item(&b, fmt.Sprintf("Still open, and the most serious (%s in all): %s.", highs(open), strings.Join(parts, "; ")))
	}

	if in.Live != nil {
		emailkit.Section(&b, liveTitle, emailkit.Navy)
		for _, l := range liveLines(in) {
			emailkit.Item(&b, l)
		}
	}

	emailkit.Section(&b, "Possible signs of compromise", emailkit.Red.Fg)
	if len(in.Leads) == 0 {
		emailkit.Item(&b, noLeads(d))
	} else {
		rows = nil
		for _, l := range in.Leads {
			rows = append(rows, []string{esc(l.Label) + " <span style=\"color:" + emailkit.Muted + "\">(" + esc(l.Key) + ")</span>",
				esc(count(l.Count) + delta(l.Delta)), esc(rating(l.Severity)), leadTicketEsc(in, l)})
		}
		table(&b, []string{"Lead", "Count", esc(in.assessor() + " rating"), "Owner / ticket"}, rows)
		emailkit.Item(&b, "Whatever the assessor's rating. None has been checked against sign-in or mail activity yet.")
	}

	emailkit.Section(&b, "This month's top "+fmt.Sprint(in.TopN)+previewTag(in, " (preview)"), emailkit.Navy)
	rows = nil
	ls := topList(in)
	for i, p := range ls.places {
		what := esc(p.c.Summary)
		if p.reason != "" {
			what += "<br><span style=\"color:" + emailkit.Muted + "\">Why: " + esc(p.reason) + "</span>"
		}
		r := []string{fmt.Sprint(i + 1), what, esc(p.c.IDs(maxIDs)), esc(now(in, p.c)), ticketEsc(in, p.c)}
		if in.Choice != nil {
			r = append(r[:4], fmt.Sprint(p.score), ticketEsc(in, p.c))
		}
		rows = append(rows, r)
	}
	if len(rows) > 0 {
		head := []string{"#", "Action", "IDs", "CrowdStrike now", "Ticket"}
		if in.Choice != nil {
			head = append(head[:4], "Place by points", "Ticket")
		}
		table(&b, head, rows)
	}
	for _, l := range ls.lines(in, false) {
		emailkit.Item(&b, l)
	}
	if in.Prev == nil {
		emailkit.Item(&b, "Last month's ten: none (first month).")
	}
	emailkit.BodyClose(&b)

	emailkit.Note(&b, "<b>Coverage:</b> "+esc(coverage(in))+"<br><b>Deck problems:</b> "+esc(problemsLine(in)))
	emailkit.Foot(&b, esc(briefNote+" "+namesNote), in.Credit)
	return b.String()
}

func toneFor(risk string) emailkit.Tone {
	switch risk {
	case deck.Critical, deck.High:
		return emailkit.Red
	case deck.Medium:
		return emailkit.Amber
	case deck.Low:
		return emailkit.Green
	}
	return emailkit.Grey
}

func list(keys []string) string {
	if len(keys) == 0 {
		return "none"
	}
	if len(keys) > 8 {
		return strings.Join(keys[:8], ", ") + fmt.Sprintf(" and %d more", len(keys)-8)
	}
	return strings.Join(keys, ", ")
}

// Text is the plain-text part of the email.
func Text(in Input) string {
	in.names = slugs(in)
	d := in.Deck
	var b strings.Builder
	fmt.Fprintf(&b, "COMPROMISE ASSESSMENT, %s: EXECUTIVE SUMMARY\n", strings.ToUpper(in.month()))
	fmt.Fprintf(&b, "%s deck of %s. Data pulled %s, compared with %s.\n\n", in.assessor(), short(d.ReportDate), short(d.CurrentPull), short(d.PreviousPull))
	risk := d.RiskLevel
	if risk == "" {
		risk = "not read"
	}
	open := Open(d)
	fmt.Fprintf(&b, "%s risk level: %s, %d finding areas.\n", in.assessor(), risk, len(d.Areas))
	if l := deckLinkText(in); l != "" {
		b.WriteString(l + "\n")
	}
	fmt.Fprintf(&b, "Open findings: %s, %d Medium, %d Low, %d Info", highs(open), open[deck.Medium], open[deck.Low], open[deck.Info])
	if in.Prev != nil {
		p := Open(*in.Prev)
		fmt.Fprintf(&b, " (last month %s, %d Medium, %d Low)", highs(p), p[deck.Medium], p[deck.Low])
	}
	b.WriteString(".\n\nWHAT CHANGED\n")
	better, worse := Changes(d)
	for _, c := range better {
		fmt.Fprintf(&b, "  better: %s %s -> %s\n", c.Label, deck.Itoa(c.Previous), deck.Itoa(c.Current))
	}
	for _, c := range worse {
		fmt.Fprintf(&b, "  worse:  %s %s -> %s\n", c.Label, deck.Itoa(c.Previous), deck.Itoa(c.Current))
	}
	if len(better)+len(worse) == 0 {
		b.WriteString("  No trend count changed by 5 or more.\n")
	}
	b.WriteString("  " + smallChanges + "\n")
	news, resolved := tagged(d)
	if len(news)+len(resolved) > 0 {
		fmt.Fprintf(&b, "  New this month: %d (%s). Resolved: %d (%s).\n", len(news), list(news), len(resolved), list(resolved))
	}
	if ser := serious(rank.Group(in.Candidates)); len(ser) > 0 {
		fmt.Fprintf(&b, "  Still open, and the most serious (%s in all):\n", highs(open))
		for i := 0; i < len(ser) && i < 3; i++ {
			fmt.Fprintf(&b, "    - %s\n", ser[i].Summary)
		}
	}
	if in.Live != nil {
		b.WriteString("\n" + strings.ToUpper(liveTitle) + "\n")
		for _, l := range liveLines(in) {
			b.WriteString("  - " + l + "\n")
		}
	}
	b.WriteString("\nPOSSIBLE SIGNS OF COMPROMISE\n")
	if len(in.Leads) == 0 {
		b.WriteString("  " + noLeads(d) + "\n")
	}
	for _, l := range in.Leads {
		fmt.Fprintf(&b, "  - %s (%s): %s%s; rating %s; ticket %s\n", l.Label, l.Key, count(l.Count), delta(l.Delta), rating(l.Severity), leadTicketText(in, l))
	}
	fmt.Fprintf(&b, "\nTHIS MONTH'S TOP %d%s\n", in.TopN, previewTag(in, " (PREVIEW, NOT FILED)"))
	ls := topList(in)
	for i, p := range ls.places {
		at := ""
		if in.Live != nil {
			at = "; CrowdStrike now: " + now(in, p.c)
		}
		if in.Choice != nil {
			at += fmt.Sprintf("; place by points: %d", p.score)
		}
		if in.Tickets {
			at += "; ticket: " + ticketText(in, p.c)
		}
		fmt.Fprintf(&b, "  %2d. %s [%s]%s\n", i+1, p.c.Summary, p.c.IDs(maxIDs), at)
		if p.reason != "" {
			fmt.Fprintf(&b, "      Why: %s\n", p.reason)
		}
	}
	for _, l := range ls.lines(in, false) {
		b.WriteString("  " + l + "\n")
	}
	if in.Prev == nil {
		b.WriteString("  Last month's ten: none (first month).\n")
	}
	fmt.Fprintf(&b, "\nCoverage: %s\nDeck problems: %s\n\n%s %s\n%s\n", coverage(in), problemsLine(in), briefNote, namesNote, in.CreditText)
	return b.String()
}
