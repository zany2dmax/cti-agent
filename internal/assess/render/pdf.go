package render

import (
	"html"
	"regexp"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/emailkit"
	"github.com/zany2dmax/cti-agent/internal/pdf"
)

// BriefPDF is Brief as a PDF, for readers who cannot open an HTML file.
func BriefPDF(in Input) []byte {
	in.names = slugs(in)
	f := frameOf(in)
	d := pdf.New(f.title, f.title, in.Generated, pdf.Style{Band: emailkit.Navy, BandText: emailkit.BandText,
		Ink: emailkit.Ink, Soft: emailkit.Soft, Muted: emailkit.Muted, Rule: emailkit.Rule})
	d.Band(in.Org, strings.ToUpper(f.title), f.sub)
	t := toneFor(in.Deck.RiskLevel)
	d.Callout(t.Fg, t.Bg, f.risk+" "+f.lead)
	briefBody(pdfSheet{d}, in)
	if d.Lost() {
		d.Small("A \"?\" can stand for a character this PDF cannot show; the HTML brief has it.")
	}
	if l := deckLinkText(in); l != "" {
		d.Small(l)
	}
	d.Small(f.foot)
	d.Small(in.CreditText)
	return d.Bytes()
}

type pdfSheet struct{ d *pdf.Doc }

func (p pdfSheet) section(title, colour string) { p.d.Section(title, colour) }
func (p pdfSheet) item(text string)             { p.d.Para(text) }

func (p pdfSheet) table(head []string, rows [][]string) {
	hs := make([]string, len(head))
	for i, h := range head {
		hs[i] = cellOf(h).Text
	}
	out := make([][]pdf.Cell, len(rows))
	for i, r := range rows {
		for _, c := range r {
			out[i] = append(out[i], cellOf(c))
		}
	}
	p.d.Table(hs, out)
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

// cellOf is a table cell's HTML as text. The caller has escaped every value,
// so what looks like a tag here is one of ours.
func cellOf(c string) pdf.Cell {
	italic := strings.HasPrefix(c, "<i>") && strings.HasSuffix(c, "</i>")
	c = strings.ReplaceAll(c, "<br>", "\n")
	return pdf.Cell{Text: html.UnescapeString(tagRe.ReplaceAllString(c, "")), Italic: italic}
}
