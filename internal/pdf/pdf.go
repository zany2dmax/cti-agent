// Package pdf writes a simple report as a PDF: a header band, headings,
// paragraphs and tables, on landscape US Letter pages. Standard library only.
//
// It is for people who cannot open an HTML attachment. The text is set in the
// standard Helvetica fonts, which every PDF reader has, so nothing is
// embedded. Those fonts cover Western European characters; anything else is
// written as its nearest plain form, or "?".
//
// Text is data. It is written as hex strings in a compressed stream, so
// nothing in it can become a PDF operator, and the file holds no links,
// scripts, forms or attachments.
package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
)

// The page, in points: US Letter, landscape.
const (
	pageW, pageH = 792.0, 612.0
	margin       = 36.0
	bottom       = pageH - 42 // below it only the footer
	width        = pageW - 2*margin

	cellSize = 8.5
	cellLine = 11.0
	cellPadX = 4.0
	cellPadY = 3.0
	sectionH = 32.0

	// maxCell is the bytes of one cell or paragraph that are kept: more is
	// not a finding, and must not become thousands of pages.
	maxCell = 8000
)

// Style is the document's colours, as "#rrggbb".
type Style struct{ Band, BandText, Ink, Soft, Muted, Rule string }

// Doc is a PDF being written, from the top down.
type Doc struct {
	title  string
	footer string
	made   time.Time
	st     Style
	pages  []*bytes.Buffer
	y      float64 // the next free point, from the top of the page

	heading, headingColor string // a Section waiting for what follows it
	lost                  bool   // a character was written as "?"
}

// New starts a document. footer is shown at the bottom of every page.
func New(title, footer string, made time.Time, st Style) *Doc {
	d := &Doc{title: title, footer: footer, made: made.UTC(), st: st}
	d.newPage()
	return d
}

func (d *Doc) newPage() {
	d.pages = append(d.pages, &bytes.Buffer{})
	d.y = margin
}

func (d *Doc) page() *bytes.Buffer { return d.pages[len(d.pages)-1] }

// need starts a page unless h points are left on this one, and draws the
// heading that waits for them.
func (d *Doc) need(h float64) {
	if d.heading != "" {
		h += sectionH
	}
	if d.y+h > bottom && d.y > margin {
		d.newPage()
	}
	if d.heading != "" {
		t := d.encode(d.heading)
		d.heading = ""
		d.text(margin, d.y+18, bold, 11, d.headingColor, t)
		d.rect(margin, d.y+23, width, 1.5, d.headingColor)
		d.y += sectionH
	}
}

// Lost reports whether any character so far was written as "?".
func (d *Doc) Lost() bool { return d.lost }

func (d *Doc) encode(s string) []byte {
	b, lost := encode(s)
	d.lost = d.lost || lost
	return b
}

// Band is the coloured header: the organisation, the heading, a subtitle.
func (d *Doc) Band(org, heading, subtitle string) {
	sub := wrap(d.encode(subtitle), regular, 9, width-28)
	sub = sub[:min(len(sub), 8)] // a band, not a page
	h := 50 + 12*float64(len(sub))
	d.rect(margin, d.y, width, h, d.st.Band)
	d.text(margin+14, d.y+19, bold, 9, d.st.BandText, d.encode(strings.ToUpper(org)))
	d.text(margin+14, d.y+37, bold, 14, "#ffffff", d.encode(heading))
	for i, l := range sub {
		d.text(margin+14, d.y+51+12*float64(i), regular, 9, d.st.BandText, l)
	}
	d.y += h + 10
}

// Callout is a tinted box with a coloured left edge.
func (d *Doc) Callout(fg, bg, text string) {
	lines := wrap(d.encode(text), regular, 10, width-28)
	h := 14*float64(len(lines)) + 14
	d.need(h)
	d.rect(margin, d.y, width, h, bg)
	d.rect(margin, d.y, 4, h, fg)
	for i, l := range lines {
		d.text(margin+14, d.y+18+14*float64(i), regular, 10, d.st.Ink, l)
	}
	d.y += h + 10
}

// Section is an underlined heading in capitals. It is drawn with what follows
// it, so it is never left alone at the foot of a page.
func (d *Doc) Section(title, color string) {
	d.need(0) // an earlier one with nothing under it
	d.heading, d.headingColor = strings.ToUpper(title), color
}

// Para is a paragraph.
func (d *Doc) Para(text string) { d.para(text, 9.5, 13, d.st.Soft) }

// Small is a paragraph in small grey type.
func (d *Doc) Small(text string) { d.para(text, 8, 11, d.st.Muted) }

func (d *Doc) para(text string, size, line float64, color string) {
	for _, l := range wrap(d.encode(text), regular, size, width) {
		d.need(line)
		d.text(margin, d.y+size, regular, size, color, l)
		d.y += line
	}
	d.y += 4
}

// Cell is one table cell.
type Cell struct {
	Text   string
	Italic bool
}

// Table is a table with a header row, repeated on every page it runs over.
// A "\n" in a cell starts a new line. A row is kept on one page when it fits.
func (d *Doc) Table(head []string, rows [][]Cell) {
	if len(head) == 0 {
		return
	}
	cells := make([][][]byte, len(rows))
	for i, r := range rows {
		cells[i] = make([][]byte, len(head))
		for c := range head {
			if c < len(r) {
				cells[i][c] = d.encode(r[c].Text)
			}
		}
	}
	heads := make([][]byte, len(head))
	for c, h := range head {
		heads[c] = d.encode(h)
	}
	ws := columns(heads, cells)
	split := func(row [][]byte, f face) (out [][][]byte, n int) {
		for c, t := range row {
			ls := wrap(t, f, cellSize, ws[c]-2*cellPadX)
			out, n = append(out, ls), max(n, len(ls))
		}
		return out, n
	}
	draw := func(ls [][][]byte, from, n int, fs func(col int) face, color string) {
		x := margin
		for c, col := range ls {
			for i := from; i < from+n && i < len(col); i++ {
				d.text(x+cellPadX, d.y+cellPadY+cellSize+cellLine*float64(i-from), fs(c), cellSize, color, col[i])
			}
			x += ws[c]
		}
		d.y += cellLine*float64(n) + 2*cellPadY
	}
	hl, hn := split(heads, bold)
	header := func() {
		draw(hl, 0, hn, func(int) face { return bold }, d.st.Soft)
		d.rect(margin, d.y-1, width, 1.2, d.st.Rule)
	}
	fits := func(y float64) int { return max(1, int((bottom-y-2*cellPadY)/cellLine)) }
	headH := cellLine*float64(hn) + 2*cellPadY
	fresh := fits(margin + sectionH + headH) // the lines a new page has room for

	first := 1
	if len(cells) > 0 {
		if _, n := split(cells[0], regular); n <= fresh {
			first = n
		}
	}
	d.need(headH + cellLine*float64(first) + 2*cellPadY)
	header()
	for i, r := range cells {
		faces := func(c int) face {
			if c < len(rows[i]) && rows[i][c].Italic {
				return italic
			}
			return regular
		}
		ls, n := split(r, regular)
		for from := 0; from < n; {
			room := bottom - d.y - 2*cellPadY
			left := n - from
			if cellLine*float64(left) > room && (left <= fresh || room < cellLine) && d.y > margin+headH {
				d.newPage()
				header()
			}
			k := min(left, fits(d.y))
			draw(ls, from, k, faces, d.st.Ink)
			if from += k; from < n {
				d.newPage()
				header()
			}
		}
		d.rect(margin, d.y-0.5, width, 0.5, d.st.Rule)
	}
	d.y += 8
}

// columns shares the page's width: every column gets what it needs while there
// is enough, and the wide ones share the rest evenly.
func columns(head [][]byte, rows [][][]byte) []float64 {
	n := len(head)
	want, least := make([]float64, n), make([]float64, n)
	see := func(c int, t []byte, f face) {
		for _, l := range bytes.Split(t, []byte("\n")) {
			want[c] = max(want[c], measure(l, f, cellSize)+2*cellPadX+0.5)
			for _, w := range bytes.Fields(l) {
				least[c] = max(least[c], min(measure(w, f, cellSize), 110)+2*cellPadX+0.5)
			}
		}
	}
	for c := range head {
		least[c] = 2*cellPadX + 8
		see(c, head[c], bold)
		for _, r := range rows {
			see(c, r[c], regular)
		}
		want[c] = max(want[c], least[c])
	}
	sum := func(v []float64) (s float64) {
		for _, x := range v {
			s += x
		}
		return s
	}
	if s := sum(least); s > width {
		for c := range least {
			least[c] *= width / s
		}
		return least
	}
	if s := sum(want); s <= width {
		for c := range want {
			want[c] *= width / s
		}
		return want
	}
	got := append([]float64(nil), least...)
	for range n {
		free, open := width-sum(got), 0
		for c := range got {
			if got[c] < want[c] {
				open++
			}
		}
		if open == 0 || free < 0.5 {
			break
		}
		for c := range got {
			if got[c] < want[c] {
				got[c] = min(want[c], got[c]+free/float64(open))
			}
		}
	}
	return got
}

// wrap breaks text into lines no wider than w. A word too long for a line is
// cut. There is always at least one line.
func wrap(t []byte, f face, size, w float64) [][]byte {
	var out [][]byte
	for _, para := range bytes.Split(t, []byte("\n")) {
		var line []byte
		for _, word := range bytes.Fields(para) {
			if len(line) > 0 {
				if joined := append(append(append([]byte(nil), line...), ' '), word...); measure(joined, f, size) <= w {
					line = joined
					continue
				}
				out = append(out, line)
			}
			for k := fit(word, f, size, w); k < len(word); k = fit(word, f, size, w) {
				out, word = append(out, word[:k]), word[k:]
			}
			line = word
		}
		out = append(out, line)
	}
	return out
}

// fit is how many of t's characters fit in w, at least one. It reads no
// further than that, so cutting up a long word is not quadratic.
func fit(t []byte, f face, size, w float64) int {
	at := 0.0
	for i := range t {
		if at += measure(t[i:i+1], f, size); at > w+1e-6 {
			return max(1, i)
		}
	}
	return len(t)
}

func measure(t []byte, f face, size float64) float64 {
	ws := &helvetica
	if f == bold {
		ws = &helveticaBold
	}
	n := 0
	for _, c := range t {
		if c >= 32 {
			n += int(ws[c-32])
		}
	}
	return float64(n) * size / 1000
}

// face is one of the three fonts. The italic has the regular one's widths.
type face string

const (
	regular face = "F1"
	bold    face = "F2"
	italic  face = "F3"
)

func num(f float64) string { return strconv.FormatFloat(f, 'f', 2, 64) }

// rgb is "#rrggbb" (or "#rgb") as PDF colour operands; anything else is black.
func rgb(s string) string {
	s = strings.TrimPrefix(s, "#")
	if len(s) == 3 {
		s = string([]byte{s[0], s[0], s[1], s[1], s[2], s[2]})
	}
	v, err := strconv.ParseUint(s, 16, 24)
	if err != nil || len(s) != 6 {
		return "0 0 0"
	}
	return fmt.Sprintf("%.3f %.3f %.3f", float64(v>>16)/255, float64(v>>8&255)/255, float64(v&255)/255)
}

func (d *Doc) rect(x, y, w, h float64, color string) {
	fmt.Fprintf(d.page(), "%s rg %s %s %s %s re f\n", rgb(color), num(x), num(pageH-y-h), num(w), num(h))
}

func (d *Doc) text(x, y float64, f face, size float64, color string, t []byte) {
	text(d.page(), x, y, f, size, color, t)
}

func text(b *bytes.Buffer, x, y float64, f face, size float64, color string, t []byte) {
	if len(t) == 0 {
		return
	}
	fmt.Fprintf(b, "BT %s rg /%s %s Tf %s %s Td <%x> Tj ET\n", rgb(color), f, num(size), num(x), num(pageH-y), t)
}

// high is WinAnsiEncoding from 0x80 to 0x9f; 0 is a code it does not use.
var high = [32]rune{'€', 0, '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', 0, 'Ž', 0,
	0, '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', 0, 'ž', 'Ÿ'}

var plain = strings.NewReplacer("→", "->", "←", "<-", "≥", ">=", "≤", "<=", "≠", "!=", "≈", "~", "−", "-",
	"‐", "-", "‑", "-", "‒", "-", "―", "—", "′", "'", "″", `"`, "↑", "^", "↓", "v", "▲", "^", "▼", "v", "✓", "[x]", "✔", "[x]", "✗", "[ ]", "✘", "[ ]",
	"●", "•", "■", "•", "▪", "•", "◦", "•", "⚠", "!", "\r\n", "\n", "\t", " ")

// Letters the encoding lacks, and the plain letter written for each.
const (
	accented = "ĀāĂăĄąĆćĈĉĊċČčĎďĐđĒēĔĕĖėĘęĚěĜĝĞğĠġĢģĤĥĦħĨĩĪīĬĭĮįİıĲĳĴĵĶķĸĹĺĻļĽľĿŀŁłŃńŅņŇňŉŊŋŌōŎŏŐőŔŕŖŗŘřŚśŜŝŞşŢţŤťŦŧŨũŪūŬŭŮůŰűŲųŴŵŶŷŹźŻżſȘșȚț"
	letters  = "AaAaAaCcCcCcCcDdDdEeEeEeEeEeGgGgGgGgHhHhIiIiIiIiIiIiJjKkkLlLlLlLlLlNnNnNnnNnOoOoOoRrRrRrSsSsSsTtTtTtUuUuUuUuUuUuWwYyZzZzsSsTt"
)

var letter = func() map[rune]byte {
	m := map[rune]byte{}
	i := 0
	for _, r := range accented {
		m[r] = letters[i]
		i++
	}
	return m
}()

// encode is text in WinAnsiEncoding, and whether a character had no form in
// it and became "?". Newlines stay; other control and invisible characters go.
func encode(s string) (out []byte, lost bool) {
	if len(s) > maxCell {
		s = strings.ToValidUTF8(s[:maxCell], "") + "…"
	}
	for _, r := range plain.Replace(s) {
		switch {
		case r == '\n' || r >= 32 && r < 127:
			out = append(out, byte(r)) // #nosec G115 -- below 127
		case r == 0xa0 || unicode.Is(unicode.Zs, r):
			out = append(out, ' ')
		case r == 0xad || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Mn, r):
		case r > 0xa0 && r <= 0xff:
			out = append(out, byte(r)) // #nosec G115 -- at most 0xff
		default:
			c := letter[r]
			for i, h := range high {
				if h == r {
					c = byte(0x80 + i) // #nosec G115 -- i is below 32
				}
			}
			if c == 0 {
				c, lost = '?', true
			}
			out = append(out, c)
		}
	}
	return out, lost
}

// Bytes is the finished file.
func (d *Doc) Bytes() []byte {
	d.need(0)
	var out bytes.Buffer
	var at []int
	obj := func(body string) {
		at = append(at, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(at), body)
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	const first = 7 // the first page's object; each page is two objects
	var kids []string
	for i := range d.pages {
		kids = append(kids, fmt.Sprintf("%d 0 R", first+2*i))
	}
	obj("<< /Type /Catalog /Pages 2 0 R /Lang (en-US) /ViewerPreferences << /DisplayDocTitle true >> >>")
	obj(fmt.Sprintf("<< /Type /Pages /Count %d /Kids [%s] >>", len(kids), strings.Join(kids, " ")))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>")
	obj(fmt.Sprintf("<< /Title <%s> /CreationDate (D:%sZ) >>", utf16Hex(d.title), d.made.Format("20060102150405")))
	for i, p := range d.pages {
		foot := bytes.NewBuffer(append([]byte(nil), p.Bytes()...))
		n := d.encode(fmt.Sprintf("Page %d of %d", i+1, len(d.pages)))
		room := width - measure(n, regular, 8) - 20
		text(foot, margin, pageH-22, regular, 8, d.st.Muted, wrap(d.encode(d.footer), regular, 8, room)[0])
		text(foot, pageW-margin-measure(n, regular, 8), pageH-22, regular, 8, d.st.Muted, n)
		var z bytes.Buffer
		w := zlib.NewWriter(&z)
		_, _ = w.Write(foot.Bytes()) // a bytes.Buffer does not fail
		_ = w.Close()
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %g %g] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>",
			pageW, pageH, first+2*i+1))
		obj(fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", z.Len(), z.String()))
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(at)+1)
	for _, o := range at {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(at)+1, xref)
	return out.Bytes()
}

func utf16Hex(s string) string {
	b := []byte{0xfe, 0xff}
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u>>8), byte(u)) // #nosec G115 -- the two halves of a uint16
	}
	return fmt.Sprintf("%x", b)
}
