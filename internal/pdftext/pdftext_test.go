package pdftext

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// build makes a PDF from numbered object bodies, object 1 being the catalog.
func build(objs ...string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	for i, o := range objs {
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	b.WriteString("trailer\n<</Root 1 0 R>>\n%%EOF")
	return b.Bytes()
}

func packed(dict, content string) string {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write([]byte(content))
	_ = w.Close()
	return fmt.Sprintf("<<%s/Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream", dict, z.Len(), z.String())
}

const plainFont = "<</Type/Font/Subtype/TrueType/Encoding/WinAnsiEncoding>>"

// onePage is a page showing content, with a one-byte font F1 and font F2.
func onePage(content, f2 string, more ...string) []byte {
	return build(append([]string{
		"<</Type/Catalog/Pages 2 0 R>>",
		"<</Type/Pages/Kids[3 0 R]/Count 1/Resources<</Font<</F1 5 0 R/F2 6 0 R>>/XObject<</X 7 0 R>>>>>>",
		"<</Type/Page/Parent 2 0 R/Contents 4 0 R>>",
		packed("", content), plainFont, f2,
	}, more...)...)
}

func read(t *testing.T, b []byte) Result {
	t.Helper()
	r, err := Text(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// The shape of a real report's indicator table: each cell drawn whole, the
// hash wrapped by its narrow column and its label in the next cell.
func TestATableOfIndicatorsComesOutReadable(t *testing.T) {
	c := `BT /F1 10 Tf 1 0 0 1 50 700 Tm (bad[.]exam) Tj (ple) Tj 1 0 0 1 300 700 Tm (Domain) Tj
1 0 0 1 50 680 Tm (` + sha[:51] + `) Tj 1 0 0 1 50 668 Tm (` + sha[51:] + `) Tj
1 0 0 1 300 680 Tm (SHA-256) Tj 1 0 0 1 400 680 Tm (Loader) Tj ET`
	want := "bad[.]example Domain\n" + sha + " SHA-256 Loader\n"
	if got := read(t, onePage(c, plainFont)).Text; got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestTwoByteFontsAreReadThroughTheirOwnTable(t *testing.T) {
	f2 := "<</Type/Font/Subtype/Type0/Encoding/Identity-H/DescendantFonts[<</DW 500/W[1[600 600] 3 9 400]>>]/ToUnicode 7 0 R>>"
	cmap := packed("", "1 beginbfchar <0001> <0043> endbfchar 2 beginbfrange <0002> <0003> <0032> <0004> <0005> [<FB01> <D83DDE00>] endbfrange")
	got := read(t, onePage("BT /F2 10 Tf <00010002000300040005> Tj ET", f2, cmap))
	if got.Text != "C23fi\U0001F600\n" || got.Partial != "" {
		t.Fatalf("%+v", got)
	}
	// A code the table lacks is reported, never guessed.
	got = read(t, onePage("BT /F2 10 Tf <00010099> Tj ET", f2, cmap))
	if got.Text != "C\n" || !strings.Contains(got.Partial, "can't be read") {
		t.Fatalf("%+v", got)
	}
}

func TestSpacingLinesAndForms(t *testing.T) {
	form := packed("/Subtype/Form/Matrix[1 0 0 1 0 -50]", "BT /F1 10 Tf (in a form) Tj ET")
	c := `q BT /F1 10 Tf 12 TL 50 700 Td [(Mer) -20 (lin) -600 (panda)] TJ
T* (December 16) Tj 1 0 0 1 105 692 Tm /F1 6 Tf (th) Tj ET Q
BI /W 1 ID (not text) Tj EI /X Do BT /F1 10 Tf 50 100 Td (esc\(aped\)\040\101) ' ET`
	got := read(t, onePage(c, plainFont, form)).Text
	want := "Merlin panda\nDecember 16th\nin a form\nesc(aped) A\n"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestInvisibleCharactersAreDropped(t *testing.T) {
	if got := clean("ev\u200bil\u202e[.]\u00adexample\u00a0x\x00"); got != "evil[.]example x" {
		t.Fatalf("%q", got)
	}
}

// Newer files keep their objects packed in a stream, and the root in a
// cross-reference stream.
func TestPackedObjects(t *testing.T) {
	a, b, c := "<</Type/Catalog/Pages 2 0 R>>", "<</Kids[3 0 R]>>", "<</Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>"
	head := fmt.Sprintf("1 0 2 %d 3 %d ", len(a)+1, len(a)+len(b)+2)
	pdf := "%PDF-1.7\n" +
		"4 0 obj\n" + packed("", "BT /F1 9 Tf (packed) Tj ET") + "\nendobj\n5 0 obj\n" + plainFont + "\nendobj\n" +
		"8 0 obj\n" + packed(fmt.Sprintf("/Type/ObjStm/N 3/First %d", len(head)), head+a+" "+b+" "+c) + "\nendobj\n" +
		"9 0 obj\n" + packed("/Type/XRef/Root 1 0 R", "x") + "\nendobj\n"
	if got := read(t, []byte(pdf)).Text; got != "packed\n" {
		t.Fatalf("%q", got)
	}
}

func TestWhatIsRefused(t *testing.T) {
	enc := bytes.Replace(onePage("BT ET", plainFont), []byte("<</Root 1 0 R>>"), []byte("<</Root 1 0 R/Encrypt 9 0 R>>"), 1)
	loop := build("<</Type/Catalog/Pages 2 0 R>>", "<</Kids[2 0 R 2 0 R]>>")
	for name, c := range map[string]struct {
		b    []byte
		want error
	}{
		"not a PDF": {[]byte("PK\x03\x04"), ErrNotPDF},
		"too large": {append([]byte("%PDF-1.7"), make([]byte, MaxFile)...), ErrTooLarge},
		"encrypted": {enc, ErrEncrypted},
		"a scan":    {onePage("q 600 0 0 800 0 0 cm /Im Do Q", plainFont), ErrNoText},
		"a loop":    {loop, nil},
		"nesting":   {build("<</Type/Catalog/Pages 2 0 R>>", strings.Repeat("[", 5000)), errLimit},
		"a bomb":    {onePage(strings.Repeat(" ", maxStream+1), plainFont), errLimit},
	} {
		_, err := Text(c.b)
		if err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
}

// A form that draws itself ends at the depth limit.
func TestAFormThatDrawsItselfEnds(t *testing.T) {
	form := packed("/Subtype/Form", "BT /F1 10 Tf (x) Tj ET /X Do /X Do")
	if _, err := Text(onePage("/X Do", plainFont, form)); err != nil {
		t.Fatal(err)
	}
}

func TestLongTextIsCutAndSaysSo(t *testing.T) {
	line := "BT /F1 10 Tf (" + strings.Repeat("word ", 200) + ") Tj ET\n"
	r := read(t, onePage(strings.Repeat(line, 200), plainFont))
	if len(r.Text) > MaxText || !strings.Contains(r.Partial, "KB of text") {
		t.Fatalf("%d bytes, %q", len(r.Text), r.Partial)
	}
}

func TestJoinHashes(t *testing.T) {
	md5 := sha[:32]
	for name, c := range map[string][2]string{
		"wrapped SHA-256":          {sha[:60] + "\n" + sha[60:] + "\nnext", sha + "\nnext"},
		"over four lines":          {sha[:20] + "\n" + sha[20:40] + "\n" + sha[40:60] + "\n" + sha[60:], sha},
		"two MD5s, each wrapped":   {md5[:20] + "\n" + md5[20:] + "\n" + md5[:20] + "\n" + md5[20:], md5 + "\n" + md5},
		"two whole MD5s":           {md5 + "\n" + md5, md5 + "\n" + md5},
		"does not add up":          {sha[:50] + "\n" + sha[50:60], sha[:50] + "\n" + sha[50:60]},
		"years":                    {"2019\n2022", "2019\n2022"},
		"label joins":              {sha[:50] + "\n" + sha[50:] + "\n SHA256 a.dll", sha + " SHA256 a.dll"},
		"the last piece is longer": {sha[:20] + "\n" + sha[20:], sha[:20] + "\n" + sha[20:]},
	} {
		if got := joinHashes(c[0]); got != c[1] {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Whatever the bytes, the reader returns: no panic it has to catch, no hang.
func FuzzText(f *testing.F) {
	f.Add(onePage("BT /F1 10 Tf (seed) Tj [(a) -500 (b)] TJ ET /X Do", plainFont, packed("/Subtype/Form", "BT ET")))
	f.Add(onePage("BT /F2 1 Tf <0001> Tj ET", "<</Subtype/Type0/ToUnicode 7 0 R/DescendantFonts[<</W[1 5 3]>>]>>",
		"<</Length 60>>stream\n1 beginbfrange <0000> <ffff> <0041> endbfrange\nendstream"))
	f.Add([]byte("%PDF-1.7 1 0 obj<</Type/Catalog/Pages 2 0 R>>2 0 obj<</Kids[3 0 R]>>3 0 obj<</Contents 4 0 R>>4 0 obj<</Length 9>>stream\nBT(a)Tj"))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Text(b)
		if err != nil && strings.Contains(err.Error(), "could not be parsed") {
			t.Fatal("the parser panicked")
		}
		if len(r.Text) > MaxText+1024 {
			t.Fatalf("%d bytes of text", len(r.Text))
		}
	})
}

func TestUTF16TextOneByte(t *testing.T) {
	for _, c := range []struct {
		add  uint32
		want string
	}{{0, "A"}, {2, "C"}, {0xFFFFFF00, "\uFFFD"}} {
		if got := utf16Text(str("A"), c.add); got != c.want {
			t.Errorf("add %#x: got %q, want %q", c.add, got, c.want)
		}
	}
}
