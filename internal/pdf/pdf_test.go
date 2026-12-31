package pdf

import (
	"bytes"
	"fmt"
	"math/rand"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var made = time.Date(2027, 1, 13, 7, 0, 0, 0, time.UTC)

func newDoc() *Doc {
	return New("A title — é", "A title", made, Style{Band: "#112233", BandText: "#abc", Ink: "#000000", Soft: "#333333", Muted: "#777777", Rule: "#cccccc"})
}

// Every object is where the cross-reference table says, and every stream is as
// long as it says: what a strict reader needs.
func checkFile(t *testing.T, b []byte) {
	t.Helper()
	m := regexp.MustCompile(`startxref\n(\d+)\n%%EOF\n$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no startxref")
	}
	at, _ := strconv.Atoi(string(m[1]))
	if !bytes.HasPrefix(b[at:], []byte("xref\n")) {
		t.Fatal("startxref does not point at the table")
	}
	n := 0
	for _, e := range regexp.MustCompile(`(\d{10}) 00000 n \n`).FindAllSubmatch(b[at:], -1) {
		n++
		off, _ := strconv.Atoi(string(e[1]))
		if !bytes.HasPrefix(b[off:], []byte(fmt.Sprintf("%d 0 obj\n", n))) {
			t.Fatalf("object %d is not at %d", n, off)
		}
		if s := regexp.MustCompile(`^\d+ 0 obj\n<< /Length (\d+) /Filter /FlateDecode >>\nstream\n`).FindSubmatch(b[off:]); s != nil {
			l, _ := strconv.Atoi(string(s[1]))
			if !bytes.HasPrefix(b[off+len(s[0])+l:], []byte("\nendstream\nendobj\n")) {
				t.Fatalf("object %d: wrong /Length", n)
			}
		}
	}
	if n < 8 {
		t.Fatalf("%d objects", n)
	}
}

// shown is one piece of text as placed on a page.
type shown struct{ x, y, w float64 }

func texts(t *testing.T, page string) []shown {
	t.Helper()
	var out []shown
	for _, m := range regexp.MustCompile(`/(F\d) ([\d.]+) Tf ([-\d.]+) ([-\d.]+) Td <([0-9a-f]*)>`).FindAllStringSubmatch(page, -1) {
		size, _ := strconv.ParseFloat(m[2], 64)
		x, _ := strconv.ParseFloat(m[3], 64)
		y, _ := strconv.ParseFloat(m[4], 64)
		var raw []byte
		if _, err := fmt.Sscanf(m[5], "%x", &raw); err != nil {
			t.Fatal(err)
		}
		out = append(out, shown{x, y, measure(raw, face(m[1]), size)})
	}
	return out
}

// Whatever the text, it stays on the page and nothing loops or panics.
func TestAnyTableStaysOnThePage(t *testing.T) {
	r := rand.New(rand.NewSource(1)) // #nosec G404 -- a repeatable test
	word := func() string {
		n := 1 + r.Intn(12)
		if r.Intn(15) == 0 {
			n = 300
		}
		from := []rune("abcWMil01.é→€\u200b\n日")
		b := make([]rune, n)
		for i := range b {
			b[i] = from[r.Intn(len(from))]
		}
		return string(b)
	}
	for range 60 {
		d := newDoc()
		d.Band("Org", "Heading", strings.Repeat(word()+" ", 5))
		cols := 1 + r.Intn(8)
		head := make([]string, cols)
		for i := range head {
			head[i] = "Column " + strconv.Itoa(i)
		}
		rows := make([][]Cell, r.Intn(40))
		for i := range rows {
			for range r.Intn(cols + 1) {
				n := r.Intn(12)
				if r.Intn(60) == 0 {
					n = 1500 // a row taller than a page
				}
				rows[i] = append(rows[i], Cell{Text: strings.Repeat(word()+" ", n), Italic: r.Intn(2) == 0})
			}
		}
		d.Section("A section", "#112233")
		d.Table(head, rows)
		d.Para(strings.Repeat(word()+" ", 200))
		for i, p := range d.pages {
			all := texts(t, p.String())
			for a, s := range all { // cells do not run into each other
				for _, o := range all[a+1:] {
					if s.y == o.y && s.x < o.x+o.w-0.01 && o.x < s.x+s.w-0.01 {
						t.Fatalf("page %d: %+v is drawn over %+v", i+1, s, o)
					}
				}
			}
			for _, s := range all {
				if s.x < margin-0.01 || s.x+s.w > pageW-margin+0.5 || s.y < pageH-bottom-0.01 || s.y > pageH-margin {
					t.Fatalf("page %d: text at %+v is off the page", i+1, s)
				}
			}
		}
		checkFile(t, d.Bytes())
	}
}

func TestALongTableRepeatsItsHeader(t *testing.T) {
	d := newDoc()
	rows := make([][]Cell, 200)
	for i := range rows {
		rows[i] = []Cell{{Text: strconv.Itoa(i)}, {Text: "x"}}
	}
	d.Table([]string{"Number", "Mark"}, rows)
	if len(d.pages) < 4 {
		t.Fatalf("%d pages", len(d.pages))
	}
	head := fmt.Sprintf("<%x>", "Number")
	seen := 0
	for i, p := range d.pages {
		if strings.Count(p.String(), head) != 1 {
			t.Errorf("page %d has no header row", i+1)
		}
		for n := range rows {
			seen += strings.Count(p.String(), fmt.Sprintf("<%x> Tj", strconv.Itoa(n)))
		}
	}
	if seen != len(rows) {
		t.Errorf("%d of %d rows were drawn", seen, len(rows))
	}
}

func TestEncode(t *testing.T) {
	for in, want := range map[string]string{
		"a → b ≥ 2":           "a -> b >= 2",
		"“x” — é…":            "\x93x\x94 \x97 \xe9\x85",
		"a\u00a0b\u200bc\x07": "a bc",
		"Łódź ↑":              "L\xf3dz ^",
		"l1\r\nl2\tz":         "l1\nl2 z",
	} {
		if got, lost := encode(in); string(got) != want || lost {
			t.Errorf("encode(%q) = %q %v, want %q", in, got, lost, want)
		}
	}
	if got, lost := encode("日"); string(got) != "?" || !lost {
		t.Errorf("a character with no form: %q %v", got, lost)
	}
}

func TestTheSameReportIsTheSameFile(t *testing.T) {
	one := func() []byte {
		d := newDoc()
		d.Callout("#aa0000", "#ffeeee", "Read this")
		d.Small("small")
		return d.Bytes()
	}
	if !bytes.Equal(one(), one()) {
		t.Error("two runs gave different files")
	}
	checkFile(t, one())
}

// A hostile deck can hold one word of megabytes; it must cost neither time nor
// pages.
func TestAnEnormousWordIsCut(t *testing.T) {
	d := newDoc()
	start := time.Now()
	d.Table([]string{"A", "B"}, [][]Cell{{{Text: strings.Repeat("W", 4<<20)}, {Text: "x"}}})
	if took := time.Since(start); took > 2*time.Second || len(d.pages) > 20 {
		t.Errorf("%s, %d pages", took, len(d.pages))
	}
}

func TestAHeadingStaysWithItsFirstRow(t *testing.T) {
	for lines := range 45 {
		d := newDoc()
		for range lines {
			d.Para("filler")
		}
		d.Section("Heading", "#112233")
		d.Table([]string{"Col"}, [][]Cell{{{Text: "one\ntwo\nthree\nfour\nfive"}}})
		for _, p := range d.pages {
			has := func(s string) bool { return strings.Contains(p.String(), fmt.Sprintf("<%x> Tj", s)) }
			if has("HEADING") != has("five") || has("Col") != has("one") {
				t.Fatalf("after %d lines the heading and its first row are apart", lines)
			}
		}
	}
}
