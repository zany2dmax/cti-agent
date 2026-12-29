// Package deck reads a monthly compromise-assessment deck (.pptx) into
// findings: the trend tables, each finding slide's lettered items with their
// severity, NEW/RESOLVED tags, count and change, and the risk level.
//
// It parses the .pptx itself (a zip of slide XML) rather than extracted text:
// tables are real rows and cells, and the title is a placeholder shape, so
// nothing depends on the order a text extractor happens to print things in.
// Standard library only.
//
// What it cannot read it reports (Deck.Unread), never guesses.
package deck

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
)

// Limits on what is read from the zip. A real deck is a few MB of XML; the
// caps stop a zip bomb, not a big deck.
const (
	MaxFileBytes  = 100 << 20 // the .pptx itself
	maxEntries    = 5000
	maxPartBytes  = 8 << 20   // one slide's XML, uncompressed
	maxTotalBytes = 128 << 20 // all slide XML read, uncompressed
	maxSlides     = 400
)

// Line is one paragraph of a slide, or one table row (Cells set, Text the
// cells joined by tabs). Lines keep the order of the slide's shapes.
//
// Bullets that PowerPoint draws but does not store as text are written out:
// an automatic "a), b), c)" becomes "a) " at the start of Text, and the
// Wingdings diamond becomes "❖ ". Without them a finding's letter is lost.
type Line struct {
	Text   string   `json:"text"`
	Cells  []string `json:"cells,omitempty"`
	Title  bool     `json:"title,omitempty"`
	Box    int      `json:"box"`              // the shape it is in, numbered from 1 on each slide
	Placed bool     `json:"placed,omitempty"` // X and Y are known
	X      int      `json:"x,omitempty"`      // the shape's left edge, in points
	Y      int      `json:"y,omitempty"`      // the shape's top edge, in points
	Auto   bool     `json:"auto,omitempty"`   // PowerPoint letters it
	Plain  bool     `json:"plain,omitempty"`  // top level, no bullet
}

// Slide is the text of one slide, in presentation order (N from 1).
// Hidden slides keep their number; Parse leaves them out.
type Slide struct {
	N      int    `json:"n"`
	Hidden bool   `json:"hidden,omitempty"`
	Lines  []Line `json:"lines"`
}

// Text is the slide's lines, one per line, for the AI fallback and tests.
func (s Slide) Text() string {
	var b strings.Builder
	for _, l := range s.Lines {
		b.WriteString(l.Text)
		b.WriteByte('\n')
	}
	return b.String()
}

// ReadSlides opens a .pptx and returns its slides' text in presentation order.
func ReadSlides(data []byte) ([]Slide, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("the deck is larger than %d bytes - not reading it", MaxFileBytes)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("not a .pptx (zip) file: %w", err)
	}
	if len(zr.File) > maxEntries {
		return nil, fmt.Errorf("the deck has more than %d parts - not reading it", maxEntries)
	}
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		files[f.Name] = f
	}
	order, err := slideOrder(files)
	if err != nil {
		return nil, err
	}
	if len(order) > maxSlides {
		return nil, fmt.Errorf("the deck has more than %d slides - not reading it", maxSlides)
	}
	var total int64
	var out []Slide
	for i, name := range order {
		f := files[name]
		if f == nil {
			return nil, fmt.Errorf("the deck names slide part %q but does not hold it", name)
		}
		b, err := readPart(f)
		if err != nil {
			return nil, err
		}
		total += int64(len(b))
		if total > maxTotalBytes {
			return nil, fmt.Errorf("the deck's slides are larger than %d bytes in all - not reading it", maxTotalBytes)
		}
		lines, hidden, err := slideLines(b)
		if err != nil {
			return nil, fmt.Errorf("slide %d: %w", i+1, err)
		}
		out = append(out, Slide{N: i + 1, Hidden: hidden, Lines: lines})
	}
	if len(out) == 0 {
		return nil, errors.New("the deck has no slides")
	}
	return out, nil
}

func readPart(f *zip.File) ([]byte, error) {
	if f.UncompressedSize64 > maxPartBytes {
		return nil, fmt.Errorf("part %s is larger than %d bytes - not reading it", f.Name, maxPartBytes)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("part %s: %w", f.Name, err)
	}
	defer func() { _ = rc.Close() }()
	// The size in the header is the zip's claim; the limited read is the check.
	b, err := io.ReadAll(io.LimitReader(rc, maxPartBytes+1))
	if err != nil {
		return nil, fmt.Errorf("part %s: %w", f.Name, err)
	}
	if len(b) > maxPartBytes {
		return nil, fmt.Errorf("part %s is larger than %d bytes - not reading it", f.Name, maxPartBytes)
	}
	return b, nil
}

// slideOrder is the slide parts in presentation order: presentation.xml's
// slide list through its relationships. A deck without them (hand-made, or
// damaged) falls back to slideN.xml by number.
func slideOrder(files map[string]*zip.File) ([]string, error) {
	pres, rels := files["ppt/presentation.xml"], files["ppt/_rels/presentation.xml.rels"]
	if pres != nil && rels != nil {
		pb, err := readPart(pres)
		if err != nil {
			return nil, err
		}
		rb, err := readPart(rels)
		if err != nil {
			return nil, err
		}
		var p struct {
			IDs []struct {
				RID string `xml:"http://schemas.openxmlformats.org/officeDocument/2006/relationships id,attr"`
			} `xml:"sldIdLst>sldId"`
		}
		var r struct {
			Rels []struct {
				ID     string `xml:"Id,attr"`
				Target string `xml:"Target,attr"`
			} `xml:"Relationship"`
		}
		if xml.Unmarshal(pb, &p) == nil && xml.Unmarshal(rb, &r) == nil && len(p.IDs) > 0 {
			target := map[string]string{}
			for _, x := range r.Rels {
				target[x.ID] = x.Target
			}
			var out []string
			for _, id := range p.IDs {
				t := target[id.RID]
				if t == "" {
					continue
				}
				if !strings.HasPrefix(t, "/") {
					t = path.Join("ppt", t)
				}
				out = append(out, strings.TrimPrefix(path.Clean(t), "/"))
			}
			if len(out) > 0 {
				return out, nil
			}
		}
	}
	type numbered struct {
		n    int
		name string
	}
	var ns []numbered
	for name := range files {
		if !strings.HasPrefix(name, "ppt/slides/slide") || !strings.HasSuffix(name, ".xml") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(name, "ppt/slides/slide"), ".xml"))
		if err == nil {
			ns = append(ns, numbered{n, name})
		}
	}
	sort.Slice(ns, func(i, j int) bool { return ns[i].n < ns[j].n })
	out := make([]string, len(ns))
	for i, x := range ns {
		out[i] = x.name
	}
	return out, nil
}

// Namespaces of the slide XML elements read here.
const (
	nsA  = "http://schemas.openxmlformats.org/drawingml/2006/main"
	nsP  = "http://schemas.openxmlformats.org/presentationml/2006/main"
	nsMC = "http://schemas.openxmlformats.org/markup-compatibility/2006"
)

// emuPerPoint converts the file's units to points.
const emuPerPoint = 12700

// shape is one open p:sp or p:graphicFrame.
type shape struct {
	box    int
	title  bool
	placed bool
	x, y   float64
	auto   map[int]counter // automatic numbering, by paragraph level
}

type counter struct {
	kind string
	n    int
}

// group is one open p:grpSp: its children are placed in its own coordinates.
type group struct{ offX, offY, extX, extY, chX, chY, chW, chH float64 }

func (g group) apply(x, y float64) (float64, float64) {
	scale := func(v, off, ext, ch, size float64) float64 {
		if size == 0 {
			return off + v - ch
		}
		return off + (v-ch)*ext/size
	}
	return scale(x, g.offX, g.extX, g.chX, g.chW), scale(y, g.offY, g.extY, g.chY, g.chH)
}

// paragraph is the open a:p.
type paragraph struct {
	text  strings.Builder
	level int
	auto  string // buAutoNum's type
	start int
	char  string // buChar's character
	font  string // buFont's typeface
}

// slideLines walks one slide's XML: every paragraph of every shape (groups
// included) as a Line, every table row as a Line with Cells. A paragraph in
// a title placeholder is marked Title. hidden is the slide's own setting.
func slideLines(b []byte) (out []Line, hidden bool, err error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	var (
		shapes  []*shape
		groups  []*group
		inGrpPr bool
		boxes   int
		para    *paragraph
		inTable int
		row     []string
		cell    *strings.Builder
		merged  bool // the open cell is covered by a merged one: not shown
	)
	place := func(l Line) Line {
		if len(shapes) == 0 {
			return l
		}
		sh := shapes[len(shapes)-1]
		l.Box, l.Title = sh.box, sh.title && l.Cells == nil
		if sh.placed {
			x, y := sh.x, sh.y
			for i := len(groups) - 1; i >= 0; i-- {
				x, y = groups[i].apply(x, y)
			}
			l.Placed, l.X, l.Y = true, int(x/emuPerPoint), int(y/emuPerPoint)
		}
		return l
	}
	flushPara := func() {
		if para == nil {
			return
		}
		p := para
		para = nil
		t := clean(p.text.String())
		if t == "" {
			return
		}
		if cell != nil {
			if cell.Len() > 0 {
				cell.WriteByte(' ')
			}
			cell.WriteString(t)
			return
		}
		l := Line{Plain: p.level == 0 && p.auto == "" && p.char == ""}
		if len(shapes) > 0 {
			t, l.Auto = shapes[len(shapes)-1].bullet(p, t)
		}
		l.Text = t
		out = append(out, place(l))
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, fmt.Errorf("unreadable slide XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Space == nsMC && t.Name.Local == "Fallback" {
				// The same content again, for older versions.
				if err := dec.Skip(); err != nil {
					return nil, false, fmt.Errorf("unreadable slide XML: %w", err)
				}
				continue
			}
			if t.Name.Space == nsP {
				switch t.Name.Local {
				case "sld":
					hidden = attr(t, "show") == "0" || attr(t, "show") == "false"
				case "sp", "graphicFrame":
					boxes++
					shapes = append(shapes, &shape{box: boxes, auto: map[int]counter{}})
				case "grpSp":
					groups = append(groups, &group{})
				case "grpSpPr":
					inGrpPr = true
				case "ph":
					if v := attr(t, "type"); (v == "title" || v == "ctrTitle") && len(shapes) > 0 {
						shapes[len(shapes)-1].title = true
					}
				}
				continue
			}
			if t.Name.Space != nsA {
				continue
			}
			switch t.Name.Local {
			case "off", "ext", "chOff", "chExt":
				switch {
				case t.Name.Local == "ext" && attr(t, "cx") == "":
					// An extension list entry, not a size.
				case inGrpPr && len(groups) > 0:
					groups[len(groups)-1].set(t)
				case !inGrpPr && len(shapes) > 0 && t.Name.Local == "off" && !shapes[len(shapes)-1].placed:
					sh := shapes[len(shapes)-1]
					sh.x, sh.y, sh.placed = num(t, "x"), num(t, "y"), true
				}
			case "tbl":
				inTable++
			case "tr":
				if inTable > 0 {
					row = []string{}
				}
			case "tc":
				if inTable > 0 {
					cell = &strings.Builder{}
					merged = isTrue(attr(t, "hMerge")) || isTrue(attr(t, "vMerge"))
				}
			case "p":
				para = &paragraph{start: 1}
			case "pPr":
				if para != nil {
					para.level = int(num(t, "lvl"))
				}
			case "buAutoNum":
				if para != nil {
					para.auto = attr(t, "type")
					if n := int(num(t, "startAt")); n > 0 {
						para.start = n
					}
				}
			case "buChar":
				if para != nil {
					para.char = attr(t, "char")
				}
			case "buFont":
				if para != nil {
					para.font = attr(t, "typeface")
				}
			case "br", "tab":
				if para != nil {
					para.text.WriteByte(' ')
				}
			case "t":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return nil, false, fmt.Errorf("unreadable slide XML: %w", err)
				}
				if para != nil {
					para.text.WriteString(s)
				}
			}
		case xml.EndElement:
			switch {
			case t.Name.Space == nsP && (t.Name.Local == "sp" || t.Name.Local == "graphicFrame"):
				if len(shapes) > 0 {
					shapes = shapes[:len(shapes)-1]
				}
			case t.Name.Space == nsP && t.Name.Local == "grpSp":
				if len(groups) > 0 {
					groups = groups[:len(groups)-1]
				}
			case t.Name.Space == nsP && t.Name.Local == "grpSpPr":
				inGrpPr = false
			case t.Name.Space == nsA && t.Name.Local == "p":
				flushPara()
			case t.Name.Space == nsA && t.Name.Local == "tc" && cell != nil:
				c := clean(cell.String())
				if merged {
					// Text left behind under a merged cell: PowerPoint does
					// not show it, so it is not part of the row.
					c = ""
				}
				row = append(row, c)
				cell, merged = nil, false
			case t.Name.Space == nsA && t.Name.Local == "tr" && row != nil:
				if strings.TrimSpace(strings.Join(row, "")) != "" {
					out = append(out, place(Line{Text: strings.Join(row, "\t"), Cells: row}))
				}
				row = nil
			case t.Name.Space == nsA && t.Name.Local == "tbl":
				inTable--
			}
		}
	}
	return out, hidden, nil
}

// letters are PowerPoint's automatic a), b), c) in order. The start comes
// from the deck, so an index into them is checked at both ends.
const letters = "abcdefghijklmnopqrstuvwxyz"

// bullet writes out what PowerPoint draws before a paragraph. Numbering
// counts per level: deeper paragraphs in between do not break it, any other
// paragraph at the same or a higher level does.
func (sh *shape) bullet(p *paragraph, text string) (string, bool) {
	for lv := range sh.auto {
		if lv > p.level || (lv == p.level && sh.auto[lv].kind != p.auto) {
			delete(sh.auto, lv)
		}
	}
	if p.auto == "" {
		if p.char == "v" && strings.HasPrefix(p.font, "Wingdings") {
			return "❖ " + text, false
		}
		return text, false
	}
	c, ok := sh.auto[p.level]
	if ok {
		c.n++
	} else {
		c = counter{kind: p.auto, n: p.start}
	}
	sh.auto[p.level] = c
	if !strings.HasPrefix(p.auto, "alphaLc") || c.n < 1 || c.n > len(letters) {
		return text, false
	}
	return letters[c.n-1:c.n] + ") " + text, true
}

func (g *group) set(t xml.StartElement) {
	switch t.Name.Local {
	case "off":
		g.offX, g.offY = num(t, "x"), num(t, "y")
	case "ext":
		g.extX, g.extY = num(t, "cx"), num(t, "cy")
	case "chOff":
		g.chX, g.chY = num(t, "x"), num(t, "y")
	case "chExt":
		g.chW, g.chH = num(t, "cx"), num(t, "cy")
	}
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// num is a numeric attribute, 0 when missing or not a number.
func num(t xml.StartElement, name string) float64 {
	n, err := strconv.ParseInt(attr(t, name), 10, 64)
	if err != nil {
		return 0
	}
	return float64(n)
}

func isTrue(v string) bool { return v == "1" || v == "true" }

// clean folds runs of white space (non-breaking ones included) into one space.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\u00a0', '\u2007', '\u202f', '\t', '\n', '\r', '\v', '\f':
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
