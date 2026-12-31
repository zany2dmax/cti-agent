package deck

import (
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/assess/decktest"
)

// within fails the test when f takes longer than limit. The limits are loose,
// for a slow machine or the race detector: before the caps these took
// minutes, and now take milliseconds.
func within(t *testing.T, what string, limit time.Duration, f func()) {
	t.Helper()
	start := time.Now()
	f()
	if took := time.Since(start); took > limit {
		t.Errorf("%s took %s, more than %s", what, took.Round(time.Millisecond), limit)
	}
}

func TestALongParagraphOfAbbreviationsIsReadInLinearTime(t *testing.T) {
	hostile := strings.Repeat("x co. ", 200<<10/6)
	within(t, "FirstSentence on 200 KB", 5*time.Second, func() {
		if got := FirstSentence(hostile); got != hostile {
			t.Errorf("a sentence ended after an abbreviation, at %d of %d", len(got), len(hostile))
		}
	})
	// The short tail reads the same as the whole text did.
	for text, want := range map[string]string{
		"Sold to Example Inc. last year. More":   "Sold to Example Inc. last year",
		"Open ports, e.g. 22 and 3389. More":     "Open ports, e.g. 22 and 3389",
		"A long word ending in disco. Then more": "A long word ending in disco",
		"Reached from 0.0.0.0/0 or 1.2. Then":    "Reached from 0.0.0.0/0 or 1.2",
		"(vs. last month) it fell. More":         "(vs. last month) it fell",
		"no. More":                               "no. More",
	} {
		if got := FirstSentence(text); got != want {
			t.Errorf("FirstSentence(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestAHostileSlideIsCutShortAndReported(t *testing.T) {
	paras := []string{
		"= a) [HIGH] Six (6) gates are open. " + strings.Repeat("windows 1 a co. ", 200<<10/16),
	}
	for i := 0; i < 20000; i++ {
		paras = append(paras, "= and 1 more gate, e.g. the one at the back.")
	}
	paras = append(paras, "= b) [LOW] Two (2) sheds are unlocked.", "= One of them holds Five (7) keys.")
	data := decktest.Build(decktest.Join(decktest.Finding(100, "7", "Gates and Sheds", paras...),
		[]decktest.Shape{decktest.Text("Data Pull Date: January 4, 2027")}))
	var d Deck
	within(t, "reading a 200 KB paragraph and 20,000 more", 10*time.Second, func() {
		slides, err := ReadSlides(data)
		if err != nil {
			t.Fatal(err)
		}
		d = Parse(slides)
	})
	s := section(t, d, "7")
	if len(s.Items) != 2 {
		t.Fatalf("%d items, want 2", len(s.Items))
	}
	a, b := s.Items[0], s.Items[1]
	if len(a.Text) > maxTextBytes || a.Count == nil || *a.Count != 6 {
		t.Errorf("item a: %d bytes, count %v", len(a.Text), a.Count)
	}
	if !hasUnread(d, "", "paragraph is longer than") || !hasUnread(d, "7", "text is longer than") {
		t.Errorf("the cut text is not reported: %+v", d.Unread)
	}
	// The counts are still read from all of a short item, once.
	if b.Count == nil || *b.Count != 2 || len(b.WordDigit) != 1 || !strings.HasSuffix(b.Text, "Five (7) keys.") {
		t.Errorf("item b = %+v", b)
	}
}

func TestLongCellsAreCutAndTheCallersSlideIsKept(t *testing.T) {
	long := strings.Repeat("é", maxLineBytes) // twice the cap, in two-byte characters
	s := Slide{N: 1, Lines: []Line{
		{Text: long + "\tx", Cells: []string{long, "x"}},
		{Text: "short"},
	}}
	var d Deck
	left := maxDeckBytes
	got := capLines(&d, s, &left)
	if c := got[0].Cells[0]; len(c) != maxLineBytes || !strings.HasSuffix(c, "é") || got[0].Text != c+"\tx" || got[1].Text != "short" {
		t.Errorf("cut to %d bytes, text %d", len(c), len(got[0].Text))
	}
	if len(s.Lines[0].Cells[0]) != len(long) {
		t.Error("the caller's slide was changed")
	}
	if len(d.Unread) != 1 || d.Unread[0].Slide != 1 || !strings.Contains(d.Unread[0].Reason, "1 paragraph is longer") {
		t.Errorf("unread = %+v", d.Unread)
	}
}

// Past the cap on a deck's text nothing more is read, and that is said once.
func TestADeckOfTooMuchTextIsCutShortAndReported(t *testing.T) {
	var d Deck
	left := 25
	one := capLines(&d, Slide{N: 1, Lines: []Line{{Text: "ten bytes."}, {Text: "ten bytes!"}, {Text: "ten more.."}, {Text: "x"}}}, &left)
	two := capLines(&d, Slide{N: 2, Lines: []Line{{Text: "x"}}}, &left)
	if len(one) != 2 || len(two) != 0 || len(d.Unread) != 1 || d.Unread[0].Slide != 1 {
		t.Errorf("kept %d and %d lines, unread %+v", len(one), len(two), d.Unread)
	}

	// The same through Parse: plain paragraphs, a little more than the cap.
	para := strings.Repeat("the gate is open ", maxLineBytes/17)
	var slides []Slide
	for n := 1; (n-1)*100*len(para) < maxDeckBytes+maxDeckBytes/8; n++ {
		s := Slide{N: n, Lines: []Line{{Text: "7 Gates – NIST CSF Protect", Title: true}, {Text: "Data Pull Date: January 4, 2027"}}}
		for i := 0; i < 100; i++ {
			s.Lines = append(s.Lines, Line{Text: para})
		}
		slides = append(slides, s)
	}
	d = Parse(slides)
	said := 0
	for _, u := range d.Unread {
		if strings.Contains(u.Reason, "bytes of text, so nothing from here on is read") {
			said++
		}
	}
	if last := d.Sections[len(d.Sections)-1]; said != 1 || last.Slide >= len(slides) || len(last.Text) > maxTextBytes {
		t.Errorf("said %d times; the last section read is on slide %d of %d, %d bytes", said, last.Slide, len(slides), len(last.Text))
	}
}
