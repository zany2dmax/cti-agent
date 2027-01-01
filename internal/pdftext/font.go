package pdftext

import (
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

// font is what is needed to read a font's strings: what each code means and
// how wide it is. The font program itself is never opened.
type font struct {
	wide   bool              // codes are two bytes
	uni    map[uint32]string // the file's own code-to-text table
	enc    [256]string       // for one-byte codes that table lacks
	hasEnc bool
	widths map[uint32]float64
	def    float64
}

func (d *doc) font(v any) (*font, error) {
	r, isRef := v.(ref)
	if isRef {
		if f, ok := d.fonts[r]; ok {
			return f, nil
		}
	}
	dv := d.dict(v)
	if dv == nil {
		return nil, nil
	}
	f := &font{widths: map[uint32]float64{}, def: 0.5}
	if sub, _ := d.get(dv["Subtype"]).(name); sub == "Type0" {
		f.wide, f.def = true, 1
		if kids := d.array(dv["DescendantFonts"]); len(kids) > 0 {
			cid := d.dict(kids[0])
			f.def = d.num(cid["DW"], 1000) / 1000
			d.cidWidths(f, d.array(cid["W"]))
		}
	} else {
		f.hasEnc = true
		d.encoding(f, dv["Encoding"])
		first := d.num(dv["FirstChar"], 0)
		for i, w := range d.array(dv["Widths"]) {
			if c := first + float64(i); c >= 0 && c < 256 {
				f.widths[uint32(c)] = d.num(w, 500) / 1000
			}
		}
		if sub == "Type3" {
			f.widths = map[uint32]float64{} // in the font's own units
		}
	}
	if o, ok := d.streamOf(dv["ToUnicode"]); ok {
		b, err := d.decode(o)
		if err == nil {
			f.uni, err = d.cmap(b)
		}
		if errors.Is(err, errLimit) {
			return nil, err
		}
	}
	if isRef {
		d.fonts[r] = f
	}
	return f, nil
}

func (d *doc) cidWidths(f *font, w []any) {
	for i := 0; i+1 < len(w); {
		c := d.num(w[i], -1)
		if list := d.array(w[i+1]); list != nil {
			for k, v := range list {
				if at := c + float64(k); at >= 0 && at <= 0xFFFF {
					f.widths[uint32(at)] = d.num(v, 1000) / 1000
				}
			}
			i += 2
			continue
		}
		if i+2 >= len(w) {
			return
		}
		last, width := d.num(w[i+1], -1), d.num(w[i+2], 1000)/1000
		if c >= 0 && last <= 0xFFFF {
			for at := c; at <= last && len(f.widths) < maxCMap; at++ {
				f.widths[uint32(at)] = width
			}
		}
		i += 3
	}
}

// decode turns a string into text. width is in ems.
func (f *font) decode(b str) (out string, width float64, glyphs, spaces int, bad bool) {
	var s strings.Builder
	step := 1
	if f.wide {
		step = 2
	}
	for i := 0; i+step <= len(b); i += step {
		c := uint32(b[i])
		if f.wide {
			c = c<<8 | uint32(b[i+1])
		} else if c == ' ' {
			spaces++
		}
		glyphs++
		if w, ok := f.widths[c]; ok {
			width += w
		} else {
			width += f.def
		}
		if u, ok := f.uni[c]; ok {
			s.WriteString(u)
		} else if f.hasEnc && f.enc[c&0xff] != "" {
			s.WriteString(f.enc[c&0xff])
		} else {
			bad = true
		}
	}
	return s.String(), width, glyphs, spaces, bad
}

// cmap reads a ToUnicode table.
func (d *doc) cmap(b []byte) (map[uint32]string, error) {
	out := map[uint32]string{}
	l := &lexer{b: b, d: d}
	code := func(v any) (uint32, bool) {
		s, ok := v.(str)
		if !ok || len(s) == 0 || len(s) > 2 {
			return 0, false
		}
		n := uint32(0)
		for _, c := range s {
			n = n<<8 | uint32(c)
		}
		return n, true
	}
	var vals []any
	for {
		v, err := l.next(0)
		if errors.Is(err, errEOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		o, ok := v.(op)
		if !ok {
			vals = append(vals, v)
			continue
		}
		switch o {
		case "endbfchar":
			for i := 0; i+1 < len(vals); i += 2 {
				if c, ok := code(vals[i]); ok {
					if to, ok := vals[i+1].(str); ok {
						out[c] = utf16Text(to, 0)
					}
				}
			}
		case "endbfrange":
			for i := 0; i+2 < len(vals); i += 3 {
				lo, ok1 := code(vals[i])
				hi, ok2 := code(vals[i+1])
				if !ok1 || !ok2 {
					continue
				}
				for c := lo; c <= hi; c++ {
					if len(out) >= maxCMap {
						return nil, errLimit
					}
					switch to := vals[i+2].(type) {
					case str:
						out[c] = utf16Text(to, c-lo)
					case []any:
						if k := int(c - lo); k < len(to) {
							if t, ok := to[k].(str); ok {
								out[c] = utf16Text(t, 0)
							}
						}
					}
				}
			}
		}
		vals = vals[:0]
	}
}

// utf16Text decodes a destination string, with add on its last unit.
func utf16Text(b str, add uint32) string {
	if len(b) == 1 {
		r := uint32(b[0]) + add
		if r > unicode.MaxRune {
			return string(unicode.ReplacementChar)
		}
		return string(rune(r))
	}
	if len(b) > 64 {
		b = b[:64]
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
	}
	if n := len(u); n > 0 {
		u[n-1] += uint16(add & 0xFFFF)
	}
	return string(utf16.Decode(u))
}

// ── one-byte encodings ──────────────────────────────────────────────────────

// encoding fills in what the codes mean when the file has no ToUnicode entry
// for them: Windows-1252, which agrees with the other standard encodings on
// every character an indicator can hold, and then the font's own changes.
func (d *doc) encoding(f *font, v any) {
	for c := 0x20; c < 0x100; c++ {
		f.enc[c] = string(rune(c))
	}
	for i, r := range cp1252 {
		f.enc[0x80+i] = string(r)
	}
	f.enc[0x7f] = ""
	e := d.dict(v)
	code := 0
	for _, x := range d.array(e["Differences"]) {
		switch x := d.get(x).(type) {
		case float64:
			code = int(x)
		case name:
			if code >= 0 && code < 256 {
				f.enc[code] = glyphText(string(x))
			}
			code++
		}
	}
}

// cp1252 is 0x80 to 0x9F; a bullet stands in for the unassigned codes, as
// PDF's own WinAnsiEncoding has it.
var cp1252 = []rune("€•‚ƒ„…†‡ˆ‰Š‹Œ•Ž••‘’“”•–—˜™š›œ•žŸ")

var glyphs = map[string]string{
	"space": " ", "exclam": "!", "quotedbl": "\"", "numbersign": "#", "dollar": "$", "percent": "%",
	"ampersand": "&", "quotesingle": "'", "parenleft": "(", "parenright": ")", "asterisk": "*", "plus": "+",
	"comma": ",", "hyphen": "-", "minus": "-", "period": ".", "slash": "/", "zero": "0", "one": "1", "two": "2",
	"three": "3", "four": "4", "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9", "colon": ":",
	"semicolon": ";", "less": "<", "equal": "=", "greater": ">", "question": "?", "at": "@", "bracketleft": "[",
	"backslash": "\\", "bracketright": "]", "asciicircum": "^", "underscore": "_", "grave": "`", "braceleft": "{",
	"bar": "|", "braceright": "}", "asciitilde": "~", "quoteleft": "‘", "quoteright": "’", "quotedblleft": "“",
	"quotedblright": "”", "endash": "–", "emdash": "—", "bullet": "•", "ellipsis": "…", "ff": "ff", "fi": "fi",
	"fl": "fl", "ffi": "ffi", "ffl": "ffl", "nbspace": " ", "section": "§", "trademark": "™", "registered": "®",
	"copyright": "©",
}

// glyphText is the text of a glyph name, or "" when the name doesn't say.
func glyphText(n string) string {
	if t, ok := glyphs[n]; ok {
		return t
	}
	if len(n) == 1 {
		return n
	}
	for _, prefix := range []string{"uni", "u"} {
		if h, ok := strings.CutPrefix(n, prefix); ok && len(h) >= 4 && len(h) <= 6 {
			if v, err := strconv.ParseUint(h, 16, 21); err == nil {
				return string(rune(v))
			}
		}
	}
	return ""
}
