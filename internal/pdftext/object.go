package pdftext

import (
	"bytes"
	"compress/zlib"
	"encoding/ascii85"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strconv"
)

// The PDF object types. Numbers are float64, booleans bool, null nil.
type (
	name string
	str  []byte
	op   string // a bare keyword: an operator, "obj", "R"
	dict map[name]any
	ref  struct{ n, g int }
)

type object struct {
	val    any
	stream []byte // raw, still encoded
}

type doc struct {
	data     []byte
	objs     map[int]object
	fonts    map[ref]*font
	root     any
	inflated int
	tokens   int
}

// ── lexer ───────────────────────────────────────────────────────────────────

type lexer struct {
	b   []byte
	pos int
	d   *doc // the token budget is the whole document's
}

var errEOF = errors.New("end of data")

func isSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == 0
}

func isDelim(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func (l *lexer) skip() {
	for l.pos < len(l.b) {
		switch c := l.b[l.pos]; {
		case isSpace(c):
			l.pos++
		case c == '%':
			for l.pos < len(l.b) && l.b[l.pos] != '\n' && l.b[l.pos] != '\r' {
				l.pos++
			}
		default:
			return
		}
	}
}

// next reads one value or keyword. References ("3 0 R") are put together by
// the callers that can meet one (arrays, dictionaries, object bodies).
func (l *lexer) next(depth int) (any, error) {
	if l.d.tokens++; l.d.tokens > maxTokens || depth > maxDepth {
		return nil, errLimit
	}
	l.skip()
	if l.pos >= len(l.b) {
		return nil, errEOF
	}
	switch c := l.b[l.pos]; c {
	case '/':
		l.pos++
		return l.name(), nil
	case '(':
		return l.literal(), nil
	case '[':
		l.pos++
		return l.array(depth)
	case '<':
		if l.pos+1 < len(l.b) && l.b[l.pos+1] == '<' {
			l.pos += 2
			return l.dict(depth)
		}
		return l.hexString(), nil
	case '>':
		if l.pos+1 < len(l.b) && l.b[l.pos+1] == '>' {
			l.pos += 2
			return op(">>"), nil
		}
		l.pos++
		return op(">"), nil
	case ']', '{', '}', ')':
		l.pos++
		return op(c), nil
	}
	start := l.pos
	for l.pos < len(l.b) && !isSpace(l.b[l.pos]) && !isDelim(l.b[l.pos]) {
		l.pos++
	}
	w := string(l.b[start:l.pos])
	if c := w[0]; c >= '0' && c <= '9' || c == '-' || c == '+' || c == '.' {
		if f, err := strconv.ParseFloat(w, 64); err == nil && f > -1e12 && f < 1e12 {
			return f, nil
		}
		return 0.0, nil // a number no reader can use; the value doesn't matter
	}
	switch w {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	}
	return op(w), nil
}

func (l *lexer) name() name {
	var out []byte
	for l.pos < len(l.b) && !isSpace(l.b[l.pos]) && !isDelim(l.b[l.pos]) {
		c := l.b[l.pos]
		if c == '#' && l.pos+2 < len(l.b) {
			if v, err := strconv.ParseUint(string(l.b[l.pos+1:l.pos+3]), 16, 8); err == nil {
				out = append(out, byte(v))
				l.pos += 3
				continue
			}
		}
		out = append(out, c)
		l.pos++
	}
	return name(out)
}

func (l *lexer) literal() str {
	l.pos++ // (
	out := str{}
	for open := 1; l.pos < len(l.b); l.pos++ {
		c := l.b[l.pos]
		switch c {
		case '(':
			open++
		case ')':
			if open--; open == 0 {
				l.pos++
				return out
			}
		case '\\':
			if l.pos++; l.pos >= len(l.b) {
				return out
			}
			switch e := l.b[l.pos]; {
			case e == 'n':
				out = append(out, '\n')
			case e == 'r':
				out = append(out, '\r')
			case e == 't':
				out = append(out, '\t')
			case e == 'b', e == 'f':
				out = append(out, ' ')
			case e == '\r':
				if l.pos+1 < len(l.b) && l.b[l.pos+1] == '\n' {
					l.pos++
				}
			case e == '\n':
			case e >= '0' && e <= '7':
				v := 0
				for k := 0; k < 3 && l.pos < len(l.b) && l.b[l.pos] >= '0' && l.b[l.pos] <= '7'; k++ {
					v = v*8 + int(l.b[l.pos]-'0')
					l.pos++
				}
				l.pos--
				out = append(out, byte(v&0xff))
			default:
				out = append(out, e)
			}
			continue
		}
		out = append(out, c)
	}
	return out
}

func (l *lexer) hexString() str {
	l.pos++ // <
	var digits []byte
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		l.pos++
		if c == '>' {
			break
		}
		if isHex(string(c)) {
			digits = append(digits, c)
		}
	}
	if len(digits)%2 == 1 {
		digits = append(digits, '0')
	}
	out := make(str, hex.DecodedLen(len(digits)))
	_, _ = hex.Decode(out, digits) // only hex digits are left
	return out
}

// push adds v to vals, turning "n g R" into a reference.
func push(vals []any, v any) []any {
	if isOp(v, "R") && len(vals) >= 2 {
		n, ok1 := vals[len(vals)-2].(float64)
		g, ok2 := vals[len(vals)-1].(float64)
		if ok1 && ok2 {
			return append(vals[:len(vals)-2], ref{int(n), int(g)})
		}
	}
	return append(vals, v)
}

func (l *lexer) array(depth int) (any, error) {
	out := []any{}
	for {
		v, err := l.next(depth + 1)
		if err != nil {
			return nil, err
		}
		if isOp(v, "]") {
			return out, nil
		}
		out = push(out, v)
	}
}

func (l *lexer) dict(depth int) (any, error) {
	vals := []any{}
	for {
		v, err := l.next(depth + 1)
		if err != nil {
			return nil, err
		}
		if isOp(v, ">>") {
			break
		}
		vals = push(vals, v)
	}
	out := dict{}
	for i := 0; i+1 < len(vals); i += 2 {
		if k, ok := vals[i].(name); ok {
			out[k] = vals[i+1]
		}
	}
	return out, nil
}

// isOp compares by type first: == on an interface that holds a slice or a map
// panics when both sides do.
func isOp(v any, want op) bool {
	o, ok := v.(op)
	return ok && o == want
}

// ── loading ─────────────────────────────────────────────────────────────────

var objRE = regexp.MustCompile(`(\d{1,9})[ \t\r\n\f\x00]+(\d{1,5})[ \t\r\n\f\x00]+obj`)

// load reads every object by scanning the file, without the cross-reference
// table: the table is one more thing that can be wrong or hostile, and the
// scan reads files whose table is broken. A later object replaces an earlier
// one with the same number, as an update to the file does.
func (d *doc) load() error {
	noEnd := false // no "endstream" in the rest of the file: don't search again
	for pos := 0; pos < len(d.data); {
		m := objRE.FindSubmatchIndex(d.data[pos:])
		if m == nil {
			break
		}
		num, _ := strconv.Atoi(string(d.data[pos+m[2] : pos+m[3]]))
		l := &lexer{b: d.data, pos: pos + m[1], d: d}
		val, err := l.value()
		if errors.Is(err, errLimit) {
			return err
		}
		if err != nil {
			pos += m[1]
			continue
		}
		o := object{val: val}
		pos = l.pos
		if dv, ok := val.(dict); ok {
			l.skip()
			if bytes.HasPrefix(d.data[l.pos:], []byte("stream")) {
				start := l.pos + len("stream")
				if start < len(d.data) && d.data[start] == '\r' {
					start++
				}
				if start < len(d.data) && d.data[start] == '\n' {
					start++
				}
				end := d.streamEnd(start, dv, &noEnd)
				o.stream = d.data[start:end]
				pos = end
			}
		}
		if err := d.add(num, o); err != nil {
			return err
		}
	}
	return d.trailers()
}

// value reads one value, putting a reference together.
func (l *lexer) value() (any, error) {
	v, err := l.next(0)
	if err != nil {
		return nil, err
	}
	if n, ok := v.(float64); ok {
		save := l.pos
		if g, err := l.next(0); err == nil {
			if gn, ok := g.(float64); ok {
				if r, err := l.next(0); err == nil && isOp(r, "R") {
					return ref{int(n), int(gn)}, nil
				}
			}
		}
		l.pos = save
	}
	return v, nil
}

func (d *doc) streamEnd(start int, dv dict, noEnd *bool) int {
	if n, ok := dv["Length"].(float64); ok && n >= 0 && n <= float64(len(d.data)-start) {
		end := start + int(n)
		l := &lexer{b: d.data, pos: end, d: d}
		l.skip()
		if bytes.HasPrefix(d.data[l.pos:], []byte("endstream")) {
			return end
		}
	}
	if !*noEnd {
		if i := bytes.Index(d.data[start:], []byte("endstream")); i >= 0 {
			return start + i
		}
		*noEnd = true
	}
	return len(d.data)
}

func (d *doc) add(num int, o object) error {
	if len(d.objs) >= maxObjects {
		return errLimit
	}
	d.objs[num] = o
	dv, ok := o.val.(dict)
	if !ok || o.stream == nil {
		return nil
	}
	switch t, _ := dv["Type"].(name); t {
	case "XRef":
		return d.trailer(dv)
	case "ObjStm":
		return d.objectStream(o)
	}
	return nil
}

// objectStream adds the objects packed in one stream.
func (d *doc) objectStream(o object) error {
	dv := o.val.(dict)
	b, err := d.decode(o)
	if err != nil {
		if errors.Is(err, errLimit) {
			return err
		}
		return nil // its objects are missing, and the page that needs them says so
	}
	n, _ := dv["N"].(float64)
	first, _ := dv["First"].(float64)
	if first < 0 || int(first) > len(b) {
		return nil
	}
	head := &lexer{b: b[:int(first)], d: d}
	for i := 0; i < int(n); i++ {
		num, err1 := head.next(0)
		off, err2 := head.next(0)
		if errors.Is(err1, errLimit) || errors.Is(err2, errLimit) {
			return errLimit
		}
		nv, ok1 := num.(float64)
		ov, ok2 := off.(float64)
		if err1 != nil || err2 != nil || !ok1 || !ok2 {
			return nil
		}
		at := int(first) + int(ov)
		if ov < 0 || at >= len(b) {
			continue
		}
		v, err := (&lexer{b: b, pos: at, d: d}).value()
		if errors.Is(err, errLimit) {
			return err
		}
		if err != nil {
			continue
		}
		if len(d.objs) >= maxObjects {
			return errLimit
		}
		d.objs[int(nv)] = object{val: v}
	}
	return nil
}

// trailer takes the document's root from a trailer, and refuses an encrypted
// file: its strings would come out as noise that looks like text.
func (d *doc) trailer(t dict) error {
	if t["Encrypt"] != nil {
		return ErrEncrypted
	}
	if r, ok := t["Root"].(ref); ok {
		d.root = r
	}
	return nil
}

func (d *doc) trailers() error {
	word := []byte("trailer")
	for pos, n := 0, 0; n < 1000; n++ {
		i := bytes.Index(d.data[pos:], word)
		if i < 0 {
			break
		}
		pos += i + len(word)
		v, err := (&lexer{b: d.data, pos: pos, d: d}).next(0)
		if errors.Is(err, errLimit) {
			return err
		}
		if t, ok := v.(dict); ok && err == nil {
			if err := d.trailer(t); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *doc) get(v any) any {
	for i := 0; i < 16; i++ {
		r, ok := v.(ref)
		if !ok {
			return v
		}
		v = d.objs[r.n].val
	}
	return nil
}

func (d *doc) dict(v any) dict {
	out, _ := d.get(v).(dict)
	return out
}

func (d *doc) array(v any) []any {
	out, _ := d.get(v).([]any)
	return out
}

func (d *doc) num(v any, def float64) float64 {
	if f, ok := d.get(v).(float64); ok {
		return f
	}
	return def
}

// streamOf follows a reference to a stream.
func (d *doc) streamOf(v any) (object, bool) {
	for i := 0; i < 16; i++ {
		r, ok := v.(ref)
		if !ok {
			return object{}, false
		}
		o := d.objs[r.n]
		if o.stream != nil {
			return o, true
		}
		v = o.val
	}
	return object{}, false
}

var errFilter = errors.New("a stream is packed in a way that is not read")

// decode undoes a stream's filters. Every byte that comes out counts against
// the document's total, so a small file can't unpack into a huge one.
func (d *doc) decode(o object) ([]byte, error) {
	dv, _ := o.val.(dict)
	filters := []any{}
	switch f := d.get(dv["Filter"]).(type) {
	case name:
		filters = append(filters, f)
	case []any:
		filters = f
	}
	if len(filters) > 4 {
		return nil, errFilter
	}
	if len(filters) > 0 && hasPredictor(d, dv["DecodeParms"]) {
		return nil, errFilter // used for images and cross-reference tables, not text
	}
	b := o.stream
	for _, f := range filters {
		n, _ := d.get(f).(name)
		var r io.Reader
		switch n {
		case "FlateDecode", "Fl":
			z, err := zlib.NewReader(bytes.NewReader(b))
			if err != nil {
				return nil, errFilter
			}
			r = z
		case "ASCII85Decode", "A85":
			if i := bytes.Index(b, []byte("~>")); i >= 0 {
				b = b[:i]
			}
			r = ascii85.NewDecoder(bytes.NewReader(bytes.TrimPrefix(bytes.TrimSpace(b), []byte("<~"))))
		case "ASCIIHexDecode", "AHx":
			r = bytes.NewReader((&lexer{b: append([]byte("<"), b...), d: d}).hexString())
		default:
			return nil, errFilter
		}
		limit := min(maxStream, maxInflated-d.inflated)
		out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
		if len(out) > limit {
			return nil, errLimit
		}
		d.inflated += len(out)
		if err != nil && len(out) == 0 {
			return nil, errFilter
		}
		b = out // a stream cut short still gives what came before the cut
	}
	return b, nil
}

func hasPredictor(d *doc, v any) bool {
	check := func(v any) bool { return d.num(d.dict(v)["Predictor"], 1) > 1 }
	for _, p := range d.array(v) {
		if check(p) {
			return true
		}
	}
	return check(v)
}
