package pdftext

import (
	"bytes"
	"errors"
	"math"
	"strings"
)

type page struct {
	dict      dict
	resources any
}

// pages walks the page tree in order.
func (d *doc) pages() ([]page, error) {
	root := d.dict(d.root)
	if root["Pages"] == nil {
		for _, o := range d.objs { // no usable trailer: find the catalog
			if dv, ok := o.val.(dict); ok && dv["Type"] == any(name("Catalog")) && dv["Pages"] != nil {
				root = dv
				break
			}
		}
	}
	var out []page
	seen := map[int]bool{}
	var walk func(v, res any, depth int)
	walk = func(v, res any, depth int) {
		r, ok := v.(ref)
		if !ok || seen[r.n] || depth > maxDepth {
			return // a loop, or a tree no writer makes
		}
		seen[r.n] = true
		n := d.dict(v)
		if n == nil {
			return
		}
		if n["Resources"] != nil {
			res = n["Resources"]
		}
		if kids := d.array(n["Kids"]); kids != nil {
			for _, k := range kids {
				walk(k, res, depth+1)
			}
			return
		}
		out = append(out, page{dict: n, resources: res})
	}
	walk(root["Pages"], nil, 0)
	if len(out) == 0 {
		return nil, errors.New("the PDF has no pages that can be found")
	}
	return out, nil
}

func (d *doc) page(p page, w *writer) error {
	parts := []any{p.dict["Contents"]}
	if a := d.array(p.dict["Contents"]); a != nil {
		parts = a
	}
	var content []byte
	for _, c := range parts {
		o, ok := d.streamOf(c)
		if !ok {
			continue
		}
		b, err := d.decode(o)
		if err != nil {
			return err
		}
		content = append(append(content, b...), '\n')
	}
	return d.run(content, p.resources, identity, w, 0)
}

// ── matrices ────────────────────────────────────────────────────────────────

type matrix [6]float64

var identity = matrix{1, 0, 0, 1, 0, 0}

func (m matrix) mul(n matrix) matrix {
	return matrix{
		m[0]*n[0] + m[1]*n[2], m[0]*n[1] + m[1]*n[3],
		m[2]*n[0] + m[3]*n[2], m[2]*n[1] + m[3]*n[3],
		m[4]*n[0] + m[5]*n[2] + n[4], m[4]*n[1] + m[5]*n[3] + n[5],
	}
}

type state struct {
	ctm            matrix
	font           *font
	size           float64
	charSp, wordSp float64
	scale          float64
	leading, rise  float64
	line, text     matrix
}

// ── the content stream ──────────────────────────────────────────────────────

const maxStack = 256

// run walks a content stream and writes the text it shows. Everything that
// only draws is ignored.
func (d *doc) run(content []byte, resources any, ctm matrix, w *writer, depth int) error {
	res := d.dict(resources)
	fonts, xobjects := d.dict(res["Font"]), d.dict(res["XObject"])
	s := state{ctm: ctm, scale: 1, line: identity, text: identity}
	var stack []state
	l := &lexer{b: content, d: d}
	args := []any{}
	num := func(i int) float64 {
		if i < len(args) {
			f, _ := args[i].(float64)
			return f
		}
		return 0
	}
	text := func(i int) str {
		if i < len(args) {
			v, _ := args[i].(str)
			return v
		}
		return nil
	}
	move := func(x, y float64) {
		s.line = matrix{1, 0, 0, 1, x, y}.mul(s.line)
		s.text = s.line
	}
	for !w.full {
		v, err := l.next(0)
		if errors.Is(err, errEOF) {
			return nil
		}
		if err != nil {
			return err
		}
		o, ok := v.(op)
		if !ok {
			if len(args) < 64 {
				args = append(args, v)
			}
			continue
		}
		switch o {
		case "q":
			if len(stack) < maxStack {
				stack = append(stack, s)
			}
		case "Q":
			if n := len(stack); n > 0 {
				s, stack = stack[n-1], stack[:n-1]
			}
		case "cm":
			s.ctm = matrix{num(0), num(1), num(2), num(3), num(4), num(5)}.mul(s.ctm)
		case "BT":
			s.line, s.text = identity, identity
		case "Tf":
			s.font, s.size = nil, num(1)
			if len(args) > 0 {
				if n, ok := args[0].(name); ok {
					if s.font, err = d.font(fonts[n]); err != nil {
						return err
					}
				}
			}
		case "Tc":
			s.charSp = num(0)
		case "Tw":
			s.wordSp = num(0)
		case "Tz":
			s.scale = num(0) / 100
		case "TL":
			s.leading = num(0)
		case "Ts":
			s.rise = num(0)
		case "Td":
			move(num(0), num(1))
		case "TD":
			s.leading = -num(1)
			move(num(0), num(1))
		case "Tm":
			s.line = matrix{num(0), num(1), num(2), num(3), num(4), num(5)}
			s.text = s.line
		case "T*":
			move(0, -s.leading)
		case "Tj":
			s.show(text(0), w)
		case "'":
			move(0, -s.leading)
			s.show(text(0), w)
		case "\"":
			s.wordSp, s.charSp = num(0), num(1)
			move(0, -s.leading)
			s.show(text(2), w)
		case "TJ":
			if len(args) > 0 {
				a, _ := args[0].([]any)
				for _, e := range a {
					switch e := e.(type) {
					case str:
						s.show(e, w)
					case float64:
						s.advance(-e / 1000 * s.size * s.scale)
					}
				}
			}
		case "Do":
			if len(args) > 0 && depth < maxFormDepth {
				if n, ok := args[0].(name); ok {
					if err := d.form(xobjects[n], resources, s.ctm, w, depth); err != nil {
						return err
					}
				}
			}
		case "ID": // an inline image: raw bytes up to EI
			l.pos = endOfImage(content, l.pos)
		}
		args = args[:0]
	}
	return nil
}

// form runs a form XObject: a piece of page kept in a stream of its own.
func (d *doc) form(v, parent any, ctm matrix, w *writer, depth int) error {
	o, ok := d.streamOf(v)
	if !ok {
		return nil
	}
	dv, _ := o.val.(dict)
	if n, _ := d.get(dv["Subtype"]).(name); n != "Form" {
		return nil // an image
	}
	b, err := d.decode(o)
	if err != nil {
		if errors.Is(err, errLimit) {
			return err
		}
		w.unreadable++
		return nil
	}
	if a := d.array(dv["Matrix"]); len(a) == 6 {
		var m matrix
		for i := range m {
			m[i] = d.num(a[i], 0)
		}
		ctm = m.mul(ctm)
	}
	res := dv["Resources"]
	if res == nil {
		res = parent
	}
	return d.run(b, res, ctm, w, depth+1)
}

func endOfImage(b []byte, pos int) int {
	for pos < len(b) {
		i := bytes.Index(b[pos:], []byte("EI"))
		if i < 0 {
			return len(b)
		}
		at := pos + i
		pos = at + 2
		if at > 0 && isSpace(b[at-1]) && (pos == len(b) || isSpace(b[pos])) {
			return pos
		}
	}
	return len(b)
}

func (s *state) advance(tx float64) {
	s.text = matrix{1, 0, 0, 1, tx, 0}.mul(s.text)
}

// show writes one string at the current position and moves past it.
func (s *state) show(b str, w *writer) {
	if s.font == nil || len(b) == 0 {
		return
	}
	at := func() (x, y float64) {
		m := matrix{1, 0, 0, 1, 0, s.rise}.mul(s.text).mul(s.ctm)
		return m[4], m[5]
	}
	m := s.text.mul(s.ctm)
	em := math.Abs(s.size) * math.Hypot(m[0], m[1])
	x, y := at()
	out, width, glyphs, spaces, bad := s.font.decode(b)
	if bad {
		w.unreadable++
	}
	s.advance((width*s.size + float64(glyphs)*s.charSp + float64(spaces)*s.wordSp) * s.scale)
	ex, ey := at()
	w.put(out, x, y, ex, ey, m[0], m[1], em)
}

// ── the output ──────────────────────────────────────────────────────────────

// writer turns placed strings into lines. Strings are kept in the order the
// file draws them; the positions only say where a line or a word ends.
type writer struct {
	b          strings.Builder
	started    bool // something is on the current line
	endX, endY float64
	em         float64 // the height of the letters before, so a superscript stays on its line
	last       rune
	full       bool
	unreadable int
}

func (w *writer) newline() {
	if w.started {
		w.add("\n")
	}
	w.started, w.last = false, '\n'
}

func (w *writer) add(s string) {
	if w.b.Len()+len(s) > MaxText {
		w.full = true
		return
	}
	w.b.WriteString(s)
}

// put writes s, which runs from (x, y) to (ex, ey) in direction (dx, dy) with
// letters em high.
func (w *writer) put(s string, x, y, ex, ey, dx, dy, em float64) {
	s = clean(s)
	if s == "" {
		return
	}
	if w.started {
		n := math.Hypot(dx, dy)
		if n == 0 {
			n, dx = 1, 1
		}
		dx, dy = dx/n, dy/n
		along := (x-w.endX)*dx + (y-w.endY)*dy
		across := math.Abs((y-w.endY)*dx - (x-w.endX)*dy)
		switch {
		case across > 0.5*max(em, w.em):
			w.newline()
		case (along > 0.15*em || along < -0.5*em) && w.last != ' ' && s[0] != ' ':
			w.add(" ")
		}
	}
	w.add(s)
	w.started, w.endX, w.endY, w.em = true, ex, ey, em
	for _, r := range s {
		w.last = r
	}
}

// clean makes the text plain: no control or invisible characters, which could
// hide words from a person or split an indicator, and no ligatures.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t', r == 0xA0, r >= 0x2000 && r <= 0x200A, r == 0x202F, r == 0x3000:
			return ' '
		case r < 0x20, r >= 0x7F && r < 0xA0, r == 0xAD, r >= 0x200B && r <= 0x200F,
			r >= 0x2028 && r <= 0x202E, r >= 0x2060 && r <= 0x206F, r == 0xFEFF, r == 0xFFFD:
			return -1
		}
		return r
	}, ligatures.Replace(s))
}

var ligatures = strings.NewReplacer("\uFB00", "ff", "\uFB01", "fi", "\uFB02", "fl", "\uFB03", "ffi", "\uFB04", "ffl")
